using System.Buffers;
using RedactingPty;
using TswapCore.Fingerprints;

namespace TswapCli;

/// <summary>
/// Brief T77 (#528, #526): <c>run</c>'s one matcher. It reports today's <see cref="FingerprintStreamMatcher"/>'s
/// matches on the raw window first, then the hits of the window's decoded views (<see cref="EscapeView"/>: JSON and
/// YAML double-quoted escapes and YAML's escaped line breaks, decoded once), found by a copy of that matcher over the
/// same scanners (every fingerprinted value, <c>:discarded</c> ones and the short forms included) and by
/// <c>run</c>'s long plaintext forms, each mapped back to the raw span of its first and last unit (D1).
/// <para>
/// D3: RedactingPty's next window starts at its hold, which may lie inside an escape or a run, so each thread keeps
/// the previous window, the state codes of its decodings and the last <see cref="PendingFrom"/>; the next window is
/// decoded from every state the previous one had at a possible hold (found with the prefix function of the new window
/// over the old one), plus a fresh start. More than 16 distinct states throw (no output text). D6: with no candidate
/// state other than a fresh start and no escape in the window, the result is exactly the raw matcher's.
/// </para>
/// <para>
/// #539: a view that itself holds an escape (a JSON string inside a JSON string: <c>\\u00e9</c>) is decoded once more,
/// and the hits of that inner view are mapped back through both. A state is therefore a pair (<see cref="ViewState"/>):
/// where the raw text's decoder stands, and where the inner one stands in the outer view. D5's and D8's bounds are the
/// same: only escapes nobody writes (an escape's own characters escaped as <c>\UXXXXXXXX</c>) or long runs exceed
/// them, and that throws. Three levels are not decoded.
/// </para>
/// <para>
/// D4: <see cref="PendingFrom"/> is the minimum of the raw matcher's hold and, per start state, the decoded copy's and
/// the forms' hold over the view up to a trailing incomplete escape, mapped to raw. D5: <see cref="MaxMatchLength"/>
/// bounds a hit spanning no escaped-break run longer than <see cref="EscapeView.BreakRunLimit"/>. D8: a hit longer
/// than that, more than <see cref="EscapeView.BreakRunLimit"/> run characters in the held tail of any view, or a held
/// tail longer than <see cref="HeldTailLimit"/> throw (no output text); RedactingPty's relay then truncates the output
/// (fail closed).
/// </para>
/// <para>
/// #543: a value written as a plain, single-quoted or block YAML scalar (folded over lines, indented, its <c>'</c>
/// doubled) is found in more views of the raw window, one per reading of a line break (<see cref="FoldReading"/>). They
/// need no state. They are built only for a window with a doubled quote or, when some value holds white space, a line
/// break with indentation after it.
/// </para>
/// <para>
/// #671: folding and escapes in one value (a double-quoted scalar a YAML writer folded, or JSON text inside a folded or
/// single-quoted one): the folded views are decoded like the raw window, once and twice. They need no state of their own
/// either: inside one line the decoder of the raw text stands where that of the folded text does, so they start from
/// its states. Between lines that holds only inside an escaped line break, so a window that begins inside one isn't
/// folded there (<see cref="FoldView.ContinuesEscapedBreak"/>).
/// </para>
/// <para>
/// #675: the other order, YAML inside a JSON string (<c>kubectl get configmap -o json</c>): the line breaks and their
/// indentation are escaped there, so a decoded view is read folded too (<see cref="FindFoldedView"/>), once decoded or twice. It is
/// done only for a view with an indented line break or a doubled quote that an escape gave (<see cref="HoldsDecodedFold"/>): the
/// views folded first find the others. It needs no state of its own: the window begins where the decoder's view has a unit.
/// Blocks whose lines have indentation of their own (#672) are not read in decoded views.
/// </para>
/// <para>
/// #672: a value whose lines have indentation of their own, in a <c>|</c> block, is found by <see cref="BlockView"/>, with each
/// indentation a block in the window may have. These views do need to know what was printed before the window: the line it
/// begins in, kept as <see cref="EscapeContext.Heads"/>.
/// </para>
/// <para>
/// #690: URL encoding (<see cref="UrlView"/>), undone once and twice in the raw window and in every view decoded from escapes
/// (<see cref="FindEncoded"/>), so for every value the scanners know; HTML entities (<see cref="HtmlView"/>), a shell's quoted <c>'</c>
/// (<see cref="ShellQuoteView"/>) and Basic credentials (<see cref="BasicCredentials"/>) once each. <c>+</c> as a space is a reading of its own, asked of the gate.
/// None has a state: a window begins where a value may, so never inside its first character's <c>%XX</c>, unless a release
/// printed a part of that.
/// </para>
/// <para>
/// Brief T80 (#686): the white-space gate. The folded and block readings (<see cref="FindFolded"/>, <see cref="FindInBlocks"/>)
/// change nothing but white space (but for a doubled quote), so a value they find that the raw text doesn't hold has white
/// space, and its stripped partner stands in one piece in the window without CR, LF, space and tab. Before building them the
/// window is stripped and the raw matcher asked (<see cref="FingerprintStreamMatcher.MayHold"/>: its scanners, and the short
/// forms with white space) and the long forms (<see cref="PlaintextFormsMatcher.MayHold"/>), at most once per window; a window
/// that holds <c>''</c> is read without asking. "No" skips those readings for that window, and nothing else. A value of white
/// space only is no longer found by these readings alone: it is masked where the raw matcher or a view decoded from escapes
/// finds it, and in these readings only when something else opens the gate (its entry looks like that of any value on one
/// line, so the gate can't tell it).
/// </para>
/// <para>
/// Each thread's state holds output (the last window and its codes) until the next window replaces it or
/// <see cref="Dispose"/> clears it; the views are pooled buffers returned cleared. The stripped window and its prefix hashes
/// are zeroed as soon as the gate has answered.
/// </para>
/// </summary>
internal sealed class RunOutputMatcher : IStreamMatcher, IDisposable
{
    private const int DefaultMaxStartStates = 16;
    // The scanner's 256-quantised cap slack plus TokenBoundary.WordHoldLimit (256), D8.
    private const int HoldSlack = 512;

    internal const string StateCapMessage = "Too many escape decoding states in one window of output; redaction stopped.";

    internal static string BreakRunMessage =>
        $"Escaped line break longer than {EscapeView.BreakRunLimit} characters inside or after a possible secret value; redaction stopped.";

    /// <summary>No figure in it: the limit follows from the longest value's length.</summary>
    internal const string HeldTailMessage =
        "More output than can be held back may begin a secret value written with escapes or folded lines; redaction stopped.";

    private readonly FingerprintStreamMatcher _raw, _copy;
    private readonly PlaintextFormsMatcher _forms;
    private readonly int _maxStartStates;
    private readonly bool _folds; // some value may be printed folded over lines
    // Brief T80, item 4: heads that differ only in how many blank lines they hold are kept as one, with their counts; false
    // only in tests (today's heads, one string each).
    private readonly bool _mergeHeads;
    // Brief T80, item 3R: false only in tests and measurements (the readings always built, the gate never asked).
    private readonly bool _whiteSpaceGate;
    private long _gateAsked;

    /// <summary>The views of <see cref="FoldView"/> have the first ordinals of <see cref="_copy"/>'s, the decoded ones the rest.</summary>
    private const int LiteralOrdinal = (int)FoldReading.Literal, TrimmedOrdinal = (int)FoldReading.Trimmed;

    /// <summary>#671: the three readings again with a <c>''</c> left as it is, as in a block or a double-quoted scalar.</summary>
    private const int UnpairedOrdinal = 3;

    /// <summary>#671: two for each of the <see cref="FoldSources"/> (its view, decoded once and twice), one for their other start states.</summary>
    private const int FirstFoldedEscapeOrdinal = 2 * UnpairedOrdinal, FoldSources = 4, OtherFoldedEscapeOrdinal = FirstFoldedEscapeOrdinal + 2 * FoldSources,
        UrlOrdinal = OtherFoldedEscapeOrdinal + 1, BasicOrdinal = UrlOrdinal + 1, HtmlOrdinal = BasicOrdinal + 1, ShellOrdinal = HtmlOrdinal + 1,
        FirstBlockOrdinal = ShellOrdinal + 1, BlockOrdinals = 16, FirstDecodedOrdinal = FirstBlockOrdinal + BlockOrdinals;
    private readonly ThreadLocal<EscapeContext> _escape = new(() => new(), trackAllValues: true);

    private RunOutputMatcher(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> longForms, int maxStartStates, bool mergeHeads,
        bool whiteSpaceGate)
    {
        _mergeHeads = mergeHeads;
        _whiteSpaceGate = whiteSpaceGate;
        _raw = raw;
        _copy = raw.SharingScanners();
        _forms = new PlaintextFormsMatcher(longForms);
        _maxStartStates = maxStartStates;
        _folds = raw.HasValuesWithWhitespace || longForms.Any(f => f.Find.AsSpan().ContainsAny(" \t\r\n"));
        long m = Math.Max(_copy.MaxMatchLength, _forms.MaxMatchLength);
        long r = EscapeView.BreakRunLimit;
        MaxMatchLength = (int)Math.Min(int.MaxValue, Math.Max(raw.MaxMatchLength, EscapeView.MaxRawPerUnit * m + r * (m - 1)));
        HeldTailLimit = (int)Math.Min(int.MaxValue, r + EscapeView.MaxRawPerUnit * (m + HoldSlack));
    }

    /// <summary>
    /// <c>run</c>'s matcher over <paramref name="raw"/> (which it then owns and disposes) and the long plaintext forms
    /// <paramref name="longForms"/> (the replacements <c>run</c> passes to the runner).
    /// </summary>
    public static RunOutputMatcher For(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> longForms) =>
        For(raw, longForms, DefaultMaxStartStates);

    /// <summary>Test seam for D3's cap of distinct start states (16).</summary>
    internal static RunOutputMatcher For(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> longForms, int maxStartStates) =>
        For(raw, longForms, maxStartStates, mergeHeads: true);

    /// <summary>Brief T80, item 4, for tests: <paramref name="mergeHeads"/> false keeps today's heads, one string each.</summary>
    internal static RunOutputMatcher For(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> longForms, int maxStartStates, bool mergeHeads) =>
        For(raw, longForms, maxStartStates, mergeHeads, whiteSpaceGate: true);

    /// <summary>Brief T80, item 3R, for tests and measurements: <paramref name="whiteSpaceGate"/> false never asks the gate and always builds the readings.</summary>
    internal static RunOutputMatcher For(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> longForms, bool whiteSpaceGate) =>
        For(raw, longForms, DefaultMaxStartStates, mergeHeads: true, whiteSpaceGate);

    internal static RunOutputMatcher For(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> longForms, int maxStartStates, bool mergeHeads,
        bool whiteSpaceGate)
    {
        ArgumentNullException.ThrowIfNull(raw);
        ArgumentNullException.ThrowIfNull(longForms);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxStartStates, 1);
        return new RunOutputMatcher(raw, longForms, maxStartStates, mergeHeads, whiteSpaceGate);
    }

    /// <summary>D5: <c>max(raw, 10m + R(m - 1))</c>, <c>m</c> the longest view match, clamped to <see cref="int.MaxValue"/>.</summary>
    public int MaxMatchLength { get; }

    /// <summary>D8's <c>H = R + 10(m + 512)</c>: the most this matcher ever holds.</summary>
    internal int HeldTailLimit { get; }

    public void FindMatches(ReadOnlySpan<char> window, ICollection<StreamMatch> matches)
    {
        _raw.FindMatches(window, matches);
        // Brief T80, item 3R: the gate's answer for this window, asked at most once (Unasked, Open or Closed).
        var gate = Gate.Unasked;
        FindFolded(window, matches, ref gate);
        var context = _escape.Value!;
        FindEncoded(window, matches);
        var heads = CandidateHeads(context, window);
        // Brief T80, item 4: what a block in the window holds doesn't depend on how many blank lines stood before it (a hit that
        // begins in them isn't reported), so one head of each range is read. Item 5: a head is written out only for a window
        // with an indented break to read.
        if (_folds && FoldView.HoldsIndentedBreak(window))
            foreach (var head in heads)
                FindInBlocks(context.At(head, head.Lo), window, matches, ref gate);
        var states = CandidateStates(context, window);
        if (states.Count == 0 && !EscapeView.HoldsEscape(window))
        {
            context.Replace(window, null, allText: true, gated: true, AfterWindowKept);
            return;
        }
        if (!states.Exists(s => s.State == ViewState.Start))
            states.Add((ViewState.Start, false));
        if (states.Count > _maxStartStates)
        {
            context.Clear();
            throw new InvalidOperationException(StateCapMessage);
        }

        // Review r2 (MiMo F1): per start state the strict reading (the brief's grammar: CR CR LF is two breaks) and, where
        // the window can make them differ, the merged reading (a child's CR LF printed through ONLCR: one break). The
        // text cannot tell which applies, so both are matched: only more masking. The merged view is an extra view of the
        // same start state; the cap counts states. #539: the inner view's readings are chosen by the outer view, which can
        // hold a CR CR the window doesn't (an escaped CR); a second one is appended below. At most four views a state.
        List<(ViewState State, bool Clamp, bool Merge, bool InnerMerge)> views = [];
        foreach (var (state, clamp) in states)
        {
            views.Add((state, clamp, false, false));
            if (MayMerge(window, state.Outer))
                views.Add((state, clamp, true, false));
        }

        List<DecodedView> recorded = [];
        var (reported, hits) = (context.Reported, context.Hits);
        reported.Clear();
        var allText = true;
        var kept = false;
        try
        {
            for (var index = 0; index < views.Count; index++)
            {
                var (state, clamp, merge, innerMerge) = views[index];
                var record = new DecodedView(state, clamp, merge, innerMerge, window.Length);
                recorded.Add(record);
                var ordinal = FirstDecodedOrdinal + 2 * (recorded.Count - 1);
                var capacity = state.Outer.Carried.Length + window.Length;
                var rawEnd = ArrayPool<int>.Shared.Rent(capacity);
                var view = record.Text = ArrayPool<char>.Shared.Rent(capacity);
                var rawStart = record.RawStart = ArrayPool<int>.Shared.Rent(capacity);
                try
                {
                    var n = record.Length = EscapeView.Decode(window, state.Outer, view, rawStart, rawEnd,
                        record.Codes.AsSpan(0, window.Length + 1), null, out _, out var outerAllText, merge);
                    allText &= outerAllText;
                    if (!innerMerge) // else the same outer view was reported before
                    {
                        Report(view.AsSpan(0, n), ordinal, rawStart, rawEnd, clamp);
                        FindFoldedView(view.AsSpan(0, n), rawStart, rawEnd, clamp, hits, reported, matches);
                        FindEncoded(view.AsSpan(0, n), rawStart, rawEnd, clamp, hits, reported, matches);
                    }
                    if (state.Inner == EscapeState.Start && !EscapeView.HoldsEscape(view.AsSpan(0, n)))
                    {
                        record.ReturnView(); // no inner view: its state is a fresh start everywhere
                        continue;
                    }
                    if (!innerMerge && MayMerge(view.AsSpan(0, n), state.Inner))
                        views.Add((state, clamp, merge, true));
                    allText &= FindInner(record, view.AsSpan(0, n), ordinal + 1, rawStart, rawEnd);
                }
                finally
                {
                    ArrayPool<int>.Shared.Return(rawEnd, clearArray: true);
                }
            }
            FindFoldedEscapes(window, states, reported, matches);
            context.Replace(window, recorded, allText, gated: false, AfterWindowKept);
            kept = true;
        }
        finally
        {
            reported.Clear();
            hits.Clear();
            if (!kept)
            {
                foreach (var record in recorded)
                    record.Return();
                context.Clear();
            }
        }

        // #539: the view decoded once more; returns whether the inner decoder stood in plain text throughout.
        bool FindInner(DecodedView record, ReadOnlySpan<char> view, int ordinal, int[] rawStart, int[] rawEnd)
        {
            var inner = record.Start.Inner;
            var capacity = inner.Carried.Length + view.Length;
            var text = ArrayPool<char>.Shared.Rent(capacity);
            var start = ArrayPool<int>.Shared.Rent(capacity);
            var end = ArrayPool<int>.Shared.Rent(capacity);
            try
            {
                var codes = record.InnerCodes = ArrayPool<int>.Shared.Rent(view.Length + 1);
                var n = EscapeView.Decode(view, inner, text, start, end, codes.AsSpan(0, view.Length + 1), null, out _, out var allInner, record.InnerMerge);
                for (var i = 0; i < n; i++)
                {
                    // The outer view's units to raw characters; what began before the window stays -1, a carried
                    // character left literal keeps the end 0 (D1).
                    start[i] = start[i] < 0 ? -1 : rawStart[start[i]];
                    end[i] = end[i] == 0 ? 0 : rawEnd[end[i] - 1];
                }
                Report(text.AsSpan(0, n), ordinal, start, end, record.Clamp);
                FindFoldedView(text.AsSpan(0, n), start, end, record.Clamp, hits, reported, matches);
                FindEncoded(text.AsSpan(0, n), start, end, record.Clamp, hits, reported, matches);
                return allInner;
            }
            finally
            {
                ArrayPool<char>.Shared.Return(text, clearArray: true);
                ArrayPool<int>.Shared.Return(start, clearArray: true);
                ArrayPool<int>.Shared.Return(end, clearArray: true);
            }
        }

        void Report(ReadOnlySpan<char> view, int ordinal, int[] rawStart, int[] rawEnd, bool clamp) =>
            ReportHits(view, ordinal, rawStart, rawEnd, clamp, hits, reported, matches);
    }

    /// <summary>
    /// The matches of one decoded view, each mapped back to its raw span and reported once. <paramref name="known"/>: another
    /// reading of the same units, already reported; a match on the same text there is left out.
    /// </summary>
    private void ReportHits(ReadOnlySpan<char> view, int ordinal, int[] rawStart, int[] rawEnd, bool clamp, List<StreamMatch> hits,
        HashSet<(int Start, int Length, string Label)> reported, ICollection<StreamMatch> matches, ReadOnlySpan<char> known = default)
    {
        hits.Clear();
        _copy.FindMatches(view, hits, ordinal);
        _forms.FindMatches(view, hits);
        foreach (var hit in hits)
        {
            var last = hit.Start + hit.Length - 1;
            if (hit.Length < 1 || hit.Start < 0 || last >= view.Length)
                continue;
            if (!known.IsEmpty && view.Slice(hit.Start, hit.Length).SequenceEqual(known.Slice(hit.Start, hit.Length)))
                continue;
            var start = rawStart[hit.Start];
            if (start < 0)
            {
                // Begun before the window (D1): a carried character left literal never starts a hit; a unit
                // the carried escape completed does only after a Release or Flush, clamped to raw 0.
                if (rawEnd[hit.Start] == 0 || !clamp)
                    continue;
                start = 0;
            }
            var end = rawEnd[last];
            if (end <= start)
                continue;
            if (end - start > MaxMatchLength)
                throw new InvalidOperationException(BreakRunMessage); // D8 T1
            if (reported.Add((start, end - start, hit.Replacement)))
                matches.Add(new StreamMatch(start, end - start, hit.Replacement));
        }
    }

    /// <summary>
    /// #675: whether an escape gave <paramref name="view"/> something YAML's folding reads: a line break with indentation after it
    /// (or nothing yet: it may follow), the break or white space in it decoded, or a <c>''</c> with a decoded quote. A unit is
    /// decoded when its raw span isn't one character.
    /// </summary>
    private static bool HoldsDecodedFold(ReadOnlySpan<char> view, ReadOnlySpan<int> rawStart, ReadOnlySpan<int> rawEnd)
    {
        for (var i = 0; ;)
        {
            var at = view[i..].IndexOfAny('\r', '\n', '\'');
            if (at < 0)
                return false;
            i += at;
            var run = view[i] == '\'' ? view[i..].IndexOfAnyExcept('\'') : view[i..].IndexOfAnyExcept(" \t\r\n");
            var end = run < 0 ? view.Length : i + run;
            if (view[i] == '\'' ? end - i > 1 : end == view.Length || view[end - 1] is ' ' or '\t')
            {
                for (var u = i; u < end; u++)
                    if (rawStart[u] < 0 || rawEnd[u] - rawStart[u] != 1)
                        return true;
            }
            i = end;
            if (i == view.Length)
                return false;
        }
    }

    /// <summary>Whether the text to come can make <see cref="HoldsDecodedFold"/> true of <paramref name="view"/>, or it is: white space at the end may come before an escaped line break, which drops it.</summary>
    private bool MayFoldDecoded(ReadOnlySpan<char> view, ReadOnlySpan<int> rawStart, ReadOnlySpan<int> rawEnd) =>
        (_folds && FoldView.TrailingSpace(view) < view.Length) || HoldsDecodedFold(view, rawStart, rawEnd);

    /// <summary>
    /// #675: the values that stand in <paramref name="view"/>, decoded from escapes, as YAML's plain, single-quoted and block
    /// scalars: <see cref="FindFolded"/> for a decoded view, each hit mapped through both. The gate is asked of the view, whose
    /// text without white space isn't the window's.
    /// </summary>
    private void FindFoldedView(ReadOnlySpan<char> view, int[] rawStart, int[] rawEnd, bool clamp, List<StreamMatch> hits,
        HashSet<(int Start, int Length, string Label)> reported, ICollection<StreamMatch> matches)
    {
        if (!HoldsDecodedFold(view, rawStart, rawEnd))
            return;
        var indented = _folds && FoldView.HoldsBreakToRead(view);
        var quotes = FoldView.HoldsDoubledQuote(view);
        if (!indented && !quotes || _whiteSpaceGate && !quotes && !MayHold(view))
            return;
        var trimmed = indented && FoldView.HoldsSpaceBeforeBreak(view);
        using var fold = new PooledView(view.Length);
        for (var ordinal = indented ? 0 : LiteralOrdinal; ordinal <= (indented && quotes ? UnpairedOrdinal + TrimmedOrdinal : TrimmedOrdinal); ordinal++)
        {
            var reading = (FoldReading)(ordinal % UnpairedOrdinal);
            if (reading == FoldReading.Trimmed && !trimmed)
                continue;
            var n = FoldView.Decode(view, reading, fold.Text, fold.Start, fold.End, pairQuotes: ordinal < UnpairedOrdinal);
            fold.MapThrough(rawStart, rawEnd, n);
            ReportHits(fold.Text.AsSpan(0, n), OtherFoldedEscapeOrdinal, fold.Start, fold.End, clamp, hits, reported, matches);
        }
    }

    /// <summary>Whether a reading of <paramref name="text"/> with URL encoding undone can differ from it: with <paramref name="plus"/>, by a <c>+</c> as a space.</summary>
    private bool HoldsUrlEncoding(ReadOnlySpan<char> text, bool plus) => plus ? _folds && text.Contains('+') : UrlView.HoldsEncoded(text);

    private delegate int Decoder(ReadOnlySpan<char> text, Span<char> view, Span<int> rawStart, Span<int> rawEnd, out int incompleteFrom);

    /// <summary>#690: the encodings undone once, each by itself, where <c>Holds</c> says the text may have it. None has a state.</summary>
    private static readonly (Func<ReadOnlySpan<char>, bool> Holds, Decoder Decode, int Ordinal)[] SimpleEncodings =
        [(HtmlView.Holds, HtmlView.Decode, HtmlOrdinal), (ShellQuoteView.Holds, ShellQuoteView.Decode, ShellOrdinal)];

    /// <summary>#690: the values that stand encoded in <paramref name="window"/> itself.</summary>
    private void FindEncoded(ReadOnlySpan<char> window, ICollection<StreamMatch> matches)
    {
        FindBasicCredentials(window, null, null, matches);
        var any = HoldsUrlEncoding(window, plus: false) || HoldsUrlEncoding(window, plus: true);
        foreach (var (holds, _, _) in SimpleEncodings)
            any = any || holds(window);
        if (!any)
            return;
        var context = _escape.Value!;
        var (hits, reported) = (context.Hits, context.Reported);
        reported.Clear();
        using var itself = new PooledView(window.Length);
        for (var i = 0; i < window.Length; i++)
            (itself.Start[i], itself.End[i]) = (i, i + 1);
        try
        {
            FindDecoded(window, itself.Start, itself.End, clamp: false, hits, reported, matches);
        }
        finally
        {
            hits.Clear();
            reported.Clear();
        }
    }

    /// <summary>#690: the values that stand encoded in <paramref name="text"/>, a view decoded from escapes, mapped to the raw text.</summary>
    private void FindEncoded(ReadOnlySpan<char> text, int[] rawStart, int[] rawEnd, bool clamp, List<StreamMatch> hits,
        HashSet<(int Start, int Length, string Label)> reported, ICollection<StreamMatch> matches)
    {
        FindBasicCredentials(text, rawStart, rawEnd, matches);
        FindDecoded(text, rawStart, rawEnd, clamp, hits, reported, matches);
    }

    private void FindDecoded(ReadOnlySpan<char> text, int[] rawStart, int[] rawEnd, bool clamp, List<StreamMatch> hits,
        HashSet<(int Start, int Length, string Label)> reported, ICollection<StreamMatch> matches)
    {
        FindUrlEncoded(text, rawStart, rawEnd, clamp, hits, reported, matches);
        foreach (var (holds, decode, ordinal) in SimpleEncodings)
        {
            if (!holds(text))
                continue;
            using var decoded = new PooledView(text.Length);
            var view = decoded.Text.AsSpan(0, decode(text, decoded.Text, decoded.Start, decoded.End, out _));
            decoded.MapThrough(rawStart, rawEnd, view.Length);
            ReportHits(view, ordinal, decoded.Start, decoded.End, clamp, hits, reported, matches);
        }
    }

    /// <summary>#690: where a value that stands encoded may have begun that <paramref name="text"/> doesn't hold whole, as an index into it.</summary>
    private int EncodedPendingFrom(ReadOnlySpan<char> text)
    {
        var pending = Math.Min(UrlEncodedPendingFrom(text), BasicCredentials.PendingFrom(text));
        foreach (var (holds, decode, ordinal) in SimpleEncodings)
        {
            if (!holds(text))
                continue;
            using var decoded = new PooledView(text.Length);
            var n = decode(text, decoded.Text, decoded.Start, decoded.End, out var incompleteFrom);
            pending = Math.Min(pending, DecodedPendingFrom(decoded, n, incompleteFrom, ordinal));
        }
        return pending;
    }

    /// <summary>The hold over a decoded view up to the encoded character the text ends in, as an index into the text.</summary>
    private int DecodedPendingFrom(PooledView decoded, int n, int incompleteFrom, int ordinal)
    {
        while (n > 0 && decoded.Start[n - 1] >= incompleteFrom)
            n--;
        var view = decoded.Text.AsSpan(0, n);
        var q = Math.Min(_copy.PendingFrom(view, ordinal), _forms.PendingFrom(view));
        return q >= n ? incompleteFrom : decoded.Start[q];
    }

    /// <summary>
    /// #690: the values in <paramref name="text"/> with URL encoding undone once and, where that holds some again, twice (a URL
    /// that is a parameter of another), each mapped to the raw text by <paramref name="rawStart"/> and <paramref name="rawEnd"/>. A
    /// hit without an encoded character counts too: for a short value what stands beside it decides (<c>%3Dab12%26</c>).
    /// </summary>
    private void FindUrlEncoded(ReadOnlySpan<char> text, int[] rawStart, int[] rawEnd, bool clamp, List<StreamMatch> hits,
        HashSet<(int Start, int Length, string Label)> reported, ICollection<StreamMatch> matches, bool again = false)
    {
        using var plain = new PooledView(text.Length);
        var (encoded, plus) = (HoldsUrlEncoding(text, plus: false), HoldsUrlEncoding(text, plus: true));
        var view = text;
        if (encoded)
        {
            view = plain.Text.AsSpan(0, UrlView.Decode(text, plusIsSpace: false, plain.Text, plain.Start, plain.End, out _));
            plain.MapThrough(rawStart, rawEnd, view.Length);
            ReportHits(view, UrlOrdinal, plain.Start, plain.End, clamp, hits, reported, matches);
        }
        if (plus)
        {
            using var spaced = new PooledView(text.Length);
            var other = spaced.Text.AsSpan(0, UrlView.Decode(text, plusIsSpace: true, spaced.Text, spaced.Start, spaced.End, out _));
            if (!_whiteSpaceGate || MayHold(other)) // it differs from the reading above by spaces only, one for one
            {
                spaced.MapThrough(rawStart, rawEnd, other.Length);
                ReportHits(other, UrlOrdinal, spaced.Start, spaced.End, clamp, hits, reported, matches, known: view);
            }
        }
        // What is encoded twice holds no + of its own: one reading of it is enough.
        if (encoded && !again)
            FindUrlEncoded(view, plain.Start, plain.End, clamp, hits, reported, matches, again: true);
    }

    /// <summary>
    /// #690: HTTP Basic credentials that hold a value (<see cref="BasicCredentials"/>): the whole base64 is masked, the user name with
    /// it, labelled as the longest value in it. <paramref name="rawStart"/> and <paramref name="rawEnd"/> map
    /// <paramref name="text"/> to the raw text (null: it is the raw text).
    /// </summary>
    private void FindBasicCredentials(ReadOnlySpan<char> text, int[]? rawStart, int[]? rawEnd, ICollection<StreamMatch> matches)
    {
        List<StreamMatch>? hits = null;
        for (var from = 0; BasicCredentials.Next(text, ref from, out var start, out var end);)
        {
            if (!BasicCredentials.TryDecode(text[start..end], out var credentials))
                continue;
            (hits ??= []).Clear();
            _copy.FindMatches(credentials, hits, BasicOrdinal);
            _forms.FindMatches(credentials, hits);
            var (first, last) = rawStart is null ? (start, end) : (rawStart[start], rawEnd![end - 1]);
            if (hits.Count == 0 || first < 0 || last <= first)
                continue;
            if (last - first > MaxMatchLength)
                throw new InvalidOperationException(BreakRunMessage);
            matches.Add(new StreamMatch(first, last - first, hits.MaxBy(h => h.Length).Replacement));
        }
    }

    /// <summary>#690: where a value that is URL-encoded may have begun that <paramref name="text"/> doesn't hold whole, as an index into it.</summary>
    private int UrlEncodedPendingFrom(ReadOnlySpan<char> text, bool again = false)
    {
        var pending = text.Length;
        foreach (var plus in (ReadOnlySpan<bool>)[false, true])
        {
            if (!HoldsUrlEncoding(text, plus))
                continue;
            using var decoded = new PooledView(text.Length);
            var m = UrlView.Decode(text, plus, decoded.Text, decoded.Start, decoded.End, out var incompleteFrom);
            while (m > 0 && decoded.Start[m - 1] >= incompleteFrom)
                m--;
            var view = decoded.Text.AsSpan(0, m);
            var q = Math.Min(_copy.PendingFrom(view, UrlOrdinal), _forms.PendingFrom(view));
            if (!again && !plus)
                q = Math.Min(q, UrlEncodedPendingFrom(view, again: true));
            pending = Math.Min(pending, q >= m ? incompleteFrom : decoded.Start[q]);
        }
        return pending;
    }

    /// <summary>
    /// #671: how the folded views before escapes are read: folded or trimmed, and with a doubled quote as one (JSON text in
    /// a single-quoted scalar) or as it is (a double-quoted scalar).
    /// </summary>
    private static (FoldReading Reading, bool PairQuotes) FoldSource(int source) =>
        (source % 2 == 0 ? FoldReading.Folded : FoldReading.Trimmed, source < 2);

    private static bool HasFoldSource(int source, bool indented, bool trimmed, bool quotes) =>
        (source % 2 == 0 || trimmed) && (source < 2 ? indented || quotes : indented && quotes);

    /// <summary>#671: the values in <paramref name="window"/> that are folded over lines and hold escapes.</summary>
    private void FindFoldedEscapes(ReadOnlySpan<char> window, List<(ViewState State, bool Clamp)> states,
        HashSet<(int Start, int Length, string Label)> reported, ICollection<StreamMatch> matches)
    {
        var indented = _folds && FoldView.HoldsIndentedBreak(window);
        var quotes = FoldView.HoldsDoubledQuote(window);
        if (!indented && !quotes)
            return;
        var trimmed = indented && FoldView.HoldsSpaceBeforeBreak(window);
        List<StreamMatch> hits = [];
        using var fold = new PooledView(window.Length);
        for (var pass = 0; pass < 2 * FoldSources; pass++)
        {
            var (source, inBreak) = (pass / 2, pass % 2 != 0);
            if (!HasFoldSource(source, indented, trimmed, quotes) || !HasState(states, window, inBreak))
                continue;
            var (reading, pair) = FoldSource(source);
            var text = fold.Text.AsSpan(0, FoldView.Decode(window, reading, fold.Text, fold.Start, fold.End, beforeEscapes: true, pair, inBreak));
            foreach (var (state, clamp) in states)
            {
                if (FoldView.ContinuesEscapedBreak(window, state.Outer) != inBreak)
                    continue;
                var ordinal = state == ViewState.Start ? FirstFoldedEscapeOrdinal + 2 * source : -1;
                for (var merge = 0; merge < (MayMerge(text, state.Outer) ? 2 : 1); merge++)
                {
                    using var outer = new PooledView(state.Outer.Carried.Length + text.Length);
                    var view = outer.Text.AsSpan(0, EscapeView.Decode(text, state.Outer, outer.Text, outer.Start, outer.End, [], null, out _, out _, merge == 1));
                    outer.MapThrough(fold, view.Length);
                    ReportHits(view, merge == 0 && ordinal >= 0 ? ordinal : OtherFoldedEscapeOrdinal, outer.Start, outer.End, clamp, hits, reported, matches);
                    if (state.Inner == EscapeState.Start && !EscapeView.HoldsEscape(view))
                        continue;
                    for (var innerMerge = 0; innerMerge < (MayMerge(view, state.Inner) ? 2 : 1); innerMerge++)
                    {
                        using var inner = new PooledView(state.Inner.Carried.Length + view.Length);
                        var twice = inner.Text.AsSpan(0, EscapeView.Decode(view, state.Inner, inner.Text, inner.Start, inner.End, [], null, out _, out _, innerMerge == 1));
                        inner.MapThrough(outer, twice.Length);
                        ReportHits(twice, merge + innerMerge == 0 && ordinal >= 0 ? ordinal + 1 : OtherFoldedEscapeOrdinal,
                            inner.Start, inner.End, clamp, hits, reported, matches);
                    }
                }
            }
        }
    }

    private static bool HasState(List<(ViewState State, bool Clamp)> states, ReadOnlySpan<char> window, bool inBreak)
    {
        foreach (var (state, _) in states)
            if (FoldView.ContinuesEscapedBreak(window, state.Outer) == inBreak)
                return true;
        return false;
    }

    /// <summary>
    /// #671: <see cref="FoldedPendingFrom"/> for the folded views decoded from <paramref name="states"/>: where a value that
    /// is folded and holds escapes may have begun.
    /// </summary>
    private int FoldedEscapesPendingFrom(ReadOnlySpan<char> window, List<ViewState> states)
    {
        var pending = window.Length;
        foreach (var inBreak in (ReadOnlySpan<bool>)[false, true])
        {
            List<ViewState> of = [];
            foreach (var state in states)
                if (FoldView.ContinuesEscapedBreak(window, state.Outer) == inBreak)
                    of.Add(state);
            // Inside an escaped break to its end, a window is only the escape decoder's: the raw text's views hold for it.
            if (of.Count > 0 && !(inBreak && window.TrimEnd(" \t\r\n").IsEmpty))
                pending = Math.Min(pending, FoldedEscapesPendingFrom(window, of, inBreak));
        }
        return pending;
    }

    private int FoldedEscapesPendingFrom(ReadOnlySpan<char> window, List<ViewState> states, bool inBreak)
    {
        var quotes = FoldView.HoldsDoubledQuote(window);
        var indented = _folds && FoldView.HoldsIndentedBreak(window);
        var trailing = _folds ? FoldView.TrailingRun(window) : window.Length;
        if (FoldView.IsEscapedBreak(window, trailing))
            trailing = window.Length; // the escape decoder's: what follows it is decoded from inside the break
        // No run to fold at the end though it ends in a break: an escaped one, or one too long.
        var asItIs = trailing == window.Length && window.Length > 0 && window[^1] is '\r' or '\n';
        var trimmedFrom = !_folds || asItIs ? window.Length : FoldView.TrailingSpace(window);
        var trimmed = trimmedFrom < trailing || (indented && FoldView.HoldsSpaceBeforeBreak(window));
        var pending = window.Length;
        indented |= trailing < window.Length || trimmed;
        if (!indented && !quotes)
            return pending;
        using var fold = new PooledView(window.Length + 1);
        for (var source = 0; source < FoldSources; source++)
        {
            if (!HasFoldSource(source, indented, trimmed, quotes))
                continue;
            var (reading, pair) = FoldSource(source);
            var tail = reading == FoldReading.Trimmed ? trimmedFrom : trailing;
            var breaks = FoldView.Breaks(window[tail..]);
            if (reading == FoldReading.Trimmed && tail < window.Length)
                breaks = Math.Max(breaks, 1);
            var n = FoldView.Decode(window[..tail], reading, fold.Text, fold.Start, fold.End, beforeEscapes: true, pair, inBreak);
            // What the text to come may make of a run at the end: a space, or a line feed more or less.
            pending = Math.Min(pending, From(breaks, '\n'));
            if (breaks > 0)
                pending = Math.Min(pending, breaks == 1 ? From(1, ' ') : From(breaks - 1, '\n'));

            int From(int units, char unit)
            {
                fold.Text.AsSpan(n, units).Fill(unit);
                var text = fold.Text.AsSpan(0, n + units);
                var first = text.Length;
                foreach (var state in states)
                {
                    for (var merge = 0; merge < (MayMerge(text, state.Outer) ? 2 : 1); merge++)
                        first = Math.Min(first, DecodedPendingFrom(text, state, merge == 1));
                }
                return first < n ? fold.Start[first] : first < text.Length ? tail : int.MaxValue;
            }
        }
        return pending;
    }

    /// <summary>#671: D4 for one folded view: what its hits, decoded once or twice, may still need, as an index into <paramref name="text"/>.</summary>
    private int DecodedPendingFrom(ReadOnlySpan<char> text, ViewState state, bool merge)
    {
        using var outer = new PooledView(state.Outer.Carried.Length + text.Length);
        var m = EscapeView.Decode(text, state.Outer, outer.Text, outer.Start, outer.End, [], null, out var incompleteFrom, out _, merge);
        while (m > 0 && outer.Start[m - 1] >= incompleteFrom)
            m--;
        var view = outer.Text.AsSpan(0, m);
        var q = Math.Min(_copy.PendingFrom(view, OtherFoldedEscapeOrdinal), _forms.PendingFrom(view));
        if (state.Inner != EscapeState.Start || EscapeView.HoldsEscape(view))
        {
            for (var innerMerge = 0; innerMerge < (MayMerge(view, state.Inner) ? 2 : 1); innerMerge++)
                q = Math.Min(q, InnerPendingFrom(view, state.Inner, OtherFoldedEscapeOrdinal, innerMerge == 1, []));
        }
        return q >= m ? incompleteFrom : Math.Max(outer.Start[q], 0);
    }

    /// <summary>A view's text and its map to the raw text, pooled and returned cleared.</summary>
    private readonly struct PooledView(int capacity) : IDisposable
    {
        public readonly char[] Text = ArrayPool<char>.Shared.Rent(Math.Max(capacity, 1));
        public readonly int[] Start = ArrayPool<int>.Shared.Rent(Math.Max(capacity, 1)), End = ArrayPool<int>.Shared.Rent(Math.Max(capacity, 1));

        /// <summary>
        /// Turns the map of the first <paramref name="count"/> units, to <paramref name="under"/>'s units, into one to what those
        /// map to. What began before the window stays -1, a carried character left literal keeps the end 0 (D1).
        /// </summary>
        public void MapThrough(PooledView under, int count) => MapThrough(under.Start, under.End, count);

        public void MapThrough(int[] underStart, int[] underEnd, int count)
        {
            for (var i = 0; i < count; i++)
            {
                Start[i] = Start[i] < 0 ? -1 : underStart[Start[i]];
                End[i] = End[i] == 0 ? 0 : underEnd[End[i] - 1];
            }
        }

        public void Dispose()
        {
            ArrayPool<char>.Shared.Return(Text, clearArray: true);
            ArrayPool<int>.Shared.Return(Start, clearArray: true);
            ArrayPool<int>.Shared.Return(End, clearArray: true);
        }
    }

    /// <summary>Brief T80, item 3R: the gate's answer for one window.</summary>
    private enum Gate { Unasked, Open, Closed }

    /// <summary>Brief T80, for tests: how often the gate was asked (stripped and searched).</summary>
    internal long GateAsked => Interlocked.Read(ref _gateAsked);

    /// <summary>
    /// Whether the folded and block readings of <paramref name="window"/> are built: asked once per window. A window that
    /// holds <c>''</c> is read without asking (the readings that pair quotes hold another text).
    /// </summary>
    private bool IsOpen(ReadOnlySpan<char> window, ref Gate gate)
    {
        if (gate == Gate.Unasked)
        {
            gate = !_whiteSpaceGate || FoldView.HoldsDoubledQuote(window) || MayHold(window) ? Gate.Open : Gate.Closed;
            if (gate == Gate.Open)
                AfterGateOpened?.Invoke();
        }
        return gate == Gate.Open;
    }

    /// <summary>The window stripped of CR, LF, space and tab into the context's buffer, and asked of; both buffers zeroed after.</summary>
    private bool MayHold(ReadOnlySpan<char> window)
    {
        Interlocked.Increment(ref _gateAsked);
        var context = _escape.Value!;
        var stripped = context.Strip(window);
        try
        {
            return _raw.MayHold(stripped, ref context.GatePrefix) || _forms.MayHold(stripped);
        }
        finally
        {
            context.ClearStripped();
        }
    }

    public int PendingFrom(ReadOnlySpan<char> window)
    {
        var rawPending = _raw.PendingFrom(window);
        var pending = Math.Min(Math.Min(rawPending, FoldedPendingFrom(window)), EncodedPendingFrom(window));
        var context = _escape.Value!;
        var known = context.Has && window.SequenceEqual(context.Text);
        if (!known)
            pending = Math.Min(pending, BlocksPendingFrom(HeadRange.Single(""), window));
        else
            foreach (var head in context.Heads)
                pending = Math.Min(pending, BlocksPendingFrom(head, window));
        if (known ? context.Gated : !EscapeView.HoldsEscape(window))
        {
            CheckHeldTail(window.Length, pending);
            if (known)
            {
                context.Pending = pending;
                if (pending < rawPending)
                    _raw.ExpectNextFrom(pending); // #547
            }
            return pending;
        }

        // A window FindMatches did not see is decoded from a fresh start only.
        List<(ViewState State, bool Merge, bool InnerMerge)> states = known
            ? [.. context.States.Select(s => (s.Start, s.Merge, s.InnerMerge))]
            : MayMerge(window, EscapeState.Start) ? [(ViewState.Start, false, false), (ViewState.Start, true, false)] : [(ViewState.Start, false, false)];
        List<List<(int Start, int End)>> runsPerState = [];
        for (var index = 0; index < states.Count; index++)
        {
            var (state, merge, innerMerge) = states[index];
            var capacity = state.Outer.Carried.Length + window.Length;
            var view = ArrayPool<char>.Shared.Rent(capacity);
            var rawStart = ArrayPool<int>.Shared.Rent(capacity);
            var rawEnd = ArrayPool<int>.Shared.Rent(capacity);
            try
            {
                List<(int Start, int End)> runs = [];
                var n = EscapeView.Decode(window, state.Outer, view, rawStart, rawEnd, [], runs, out var incompleteFrom, out _, merge);
                runsPerState.Add(runs);
                // D4 step 2: the view of window[..k], k the start of a trailing incomplete escape.
                var m = n;
                while (m > 0 && rawStart[m - 1] >= incompleteFrom)
                    m--;
                var q = Math.Min(_copy.PendingFrom(view.AsSpan(0, m), FirstDecodedOrdinal + 2 * index), _forms.PendingFrom(view.AsSpan(0, m)));
                if (MayFoldDecoded(view.AsSpan(0, m), rawStart, rawEnd))
                    q = Math.Min(q, FoldedPendingFrom(view.AsSpan(0, m), decoded: true)); // #675
                q = Math.Min(q, EncodedPendingFrom(view.AsSpan(0, m))); // #690
                if (state.Inner != EscapeState.Start || EscapeView.HoldsEscape(view.AsSpan(0, m)))
                {
                    if (!known && !innerMerge && MayMerge(view.AsSpan(0, m), state.Inner))
                        states.Add((state, merge, true));
                    List<(int Start, int End)> innerRuns = [];
                    q = Math.Min(q, InnerPendingFrom(view.AsSpan(0, m), state.Inner, FirstDecodedOrdinal + 2 * index + 1, innerMerge, innerRuns, rawStart, rawEnd));
                    runsPerState.Add([.. innerRuns.Where(r => r.End > r.Start).Select(r => (Math.Max(rawStart[r.Start], 0), rawEnd[r.End - 1]))]);
                }
                pending = Math.Min(pending, q >= m ? incompleteFrom : Math.Max(rawStart[q], 0));
            }
            finally
            {
                ArrayPool<char>.Shared.Return(view, clearArray: true);
                ArrayPool<int>.Shared.Return(rawStart, clearArray: true);
                ArrayPool<int>.Shared.Return(rawEnd, clearArray: true);
            }
        }

        pending = Math.Min(pending, FoldedEscapesPendingFrom(window, [.. states.Select(s => s.State).Distinct()])); // #671

        // D8 T2: in any view, the escaped-break run characters inside window[pending..].
        foreach (var runs in runsPerState)
        {
            long inTail = 0;
            foreach (var (start, end) in runs)
                inTail += Math.Max(0, end - Math.Max(start, pending));
            if (inTail > EscapeView.BreakRunLimit)
            {
                context.Clear();
                throw new InvalidOperationException(BreakRunMessage);
            }
        }
        CheckHeldTail(window.Length, pending);
        if (known)
        {
            context.Pending = pending;
            _raw.ExpectNextFrom(pending); // #547: the views may hold more than the raw matcher did
        }
        return pending;
    }

    /// <summary>#543: the values in <paramref name="window"/> read as YAML's plain, single-quoted and block scalars.</summary>
    private void FindFolded(ReadOnlySpan<char> window, ICollection<StreamMatch> matches, ref Gate gate)
    {
        var indented = _folds && FoldView.HoldsBreakToRead(window);
        if (!indented && !FoldView.HoldsDoubledQuote(window))
            return;
        if (!IsOpen(window, ref gate))
            return;
        var view = ArrayPool<char>.Shared.Rent(window.Length);
        var rawStart = ArrayPool<int>.Shared.Rent(window.Length);
        var rawEnd = ArrayPool<int>.Shared.Rent(window.Length);
        var context = _escape.Value!;
        var (hits, reported) = (context.Hits, context.Reported);
        reported.Clear();
        try
        {
            // Without an indented line break the readings are the same.
            var trimmed = indented && FoldView.HoldsSpaceBeforeBreak(window);
            var last = indented && FoldView.HoldsDoubledQuote(window) ? UnpairedOrdinal + TrimmedOrdinal : TrimmedOrdinal;
            for (var ordinal = indented ? 0 : LiteralOrdinal; ordinal <= last; ordinal++)
            {
                var reading = (FoldReading)(ordinal % UnpairedOrdinal);
                if (reading == FoldReading.Trimmed && !trimmed)
                    continue;
                var n = FoldView.Decode(window, reading, view, rawStart, rawEnd, pairQuotes: ordinal < UnpairedOrdinal);
                hits.Clear();
                _copy.FindMatches(view.AsSpan(0, n), hits, ordinal);
                _forms.FindMatches(view.AsSpan(0, n), hits);
                foreach (var hit in hits)
                {
                    if (hit.Length < 1 || hit.Start < 0 || hit.Start + hit.Length > n)
                        continue;
                    var (start, end) = (rawStart[hit.Start], rawEnd[hit.Start + hit.Length - 1]);
                    if (window[start..end].SequenceEqual(view.AsSpan(hit.Start, hit.Length)))
                        continue; // written as it is: the raw matcher's
                    if (end - start > MaxMatchLength)
                        throw new InvalidOperationException(BreakRunMessage);
                    if (reported.Add((start, end - start, hit.Replacement)))
                        matches.Add(new StreamMatch(start, end - start, hit.Replacement));
                }
            }
        }
        finally
        {
            hits.Clear();
            reported.Clear();
            ArrayPool<char>.Shared.Return(view, clearArray: true);
            ArrayPool<int>.Shared.Return(rawStart, clearArray: true);
            ArrayPool<int>.Shared.Return(rawEnd, clearArray: true);
        }
    }

    /// <summary>
    /// #543: where a value written that way may have begun that <paramref name="window"/> doesn't hold whole. A line break
    /// at its end is read in every way the text to come can decide: as a space, or as one line feed more or less.
    /// </summary>
    /// <param name="decoded">#675: <paramref name="window"/> is a view decoded from escapes.</param>
    private int FoldedPendingFrom(ReadOnlySpan<char> window, bool decoded = false)
    {
        var indented = _folds && FoldView.HoldsBreakToRead(window);
        var trailing = _folds ? FoldView.TrailingRun(window) : window.Length;
        // White space at the end may come before a line break, which drops it.
        var trimmedFrom = _folds ? FoldView.TrailingSpace(window) : window.Length;
        var trimmed = trimmedFrom < trailing || (indented && FoldView.HoldsSpaceBeforeBreak(window));
        var pending = window.Length;
        var quotes = FoldView.HoldsDoubledQuote(window);
        var folded = indented || trimmed || trailing < window.Length;
        if (!folded && !quotes)
            return pending;
        var view = ArrayPool<char>.Shared.Rent(window.Length + 1);
        var rawStart = ArrayPool<int>.Shared.Rent(window.Length + 1);
        var rawEnd = ArrayPool<int>.Shared.Rent(window.Length + 1);
        try
        {
            for (var ordinal = 0; ordinal <= (folded && quotes ? UnpairedOrdinal + TrimmedOrdinal : TrimmedOrdinal); ordinal++)
            {
                var reading = (FoldReading)(ordinal % UnpairedOrdinal);
                if (reading == FoldReading.Trimmed && !trimmed)
                    continue;
                var tail = reading == FoldReading.Trimmed ? trimmedFrom : trailing;
                var breaks = FoldView.Breaks(window[tail..]);
                if (reading == FoldReading.Trimmed && tail < window.Length)
                    breaks = Math.Max(breaks, 1);
                var n = FoldView.Decode(window[..tail], reading, view, rawStart, rawEnd, pairQuotes: ordinal < UnpairedOrdinal);
                pending = Math.Min(pending, From(breaks, '\n', ordinal));
                if (breaks > 0 && reading != FoldReading.Literal)
                    pending = Math.Min(pending, breaks == 1 ? From(1, ' ', ordinal) : From(breaks - 1, '\n', ordinal));

                int From(int units, char unit, int ordinal)
                {
                    view.AsSpan(n, units).Fill(unit);
                    var text = view.AsSpan(0, n + units);
                    var q = Math.Min(_copy.PendingFrom(text, decoded ? OtherFoldedEscapeOrdinal : ordinal), _forms.PendingFrom(text));
                    return q < n ? rawStart[q] : q < text.Length ? tail : int.MaxValue;
                }
            }
            return pending;
        }
        finally
        {
            ArrayPool<char>.Shared.Return(view, clearArray: true);
            ArrayPool<int>.Shared.Return(rawStart, clearArray: true);
            ArrayPool<int>.Shared.Return(rawEnd, clearArray: true);
        }
    }

    /// <summary>
    /// #672: the <see cref="BlockView.Head"/>s of what was printed before <paramref name="window"/>; an empty one when it goes on
    /// from nothing. Brief T80, item 4: heads that differ only in how many blank lines they hold come as one range
    /// (<see cref="HeadRange"/>). Each head of the last window is carried from continuation to continuation (a head is the same
    /// however the text was cut), so <see cref="BlockView.Head"/> reads each piece of the text once per range.
    /// </summary>
    private List<HeadRange> CandidateHeads(EscapeContext context, ReadOnlySpan<char> window)
    {
        var result = context.NextHeads;
        result.Clear();
        if (!_folds || !context.Has)
        {
            result.Add(HeadRange.Single(""));
            return result;
        }
        var continuations = context.Continuations;
        continuations.Clear();
        if (context.Pending < 0)
            continuations.Add(context.Text.Length);
        else
            Continuations(context.Text, window, context.Pending, continuations);
        if (!_mergeHeads)
        {
            result.AddRange(TodaysHeads(context, continuations));
            return result;
        }
        var heads = context.HeadSet;
        heads.Clear();
        var (current, next) = (context.Current, context.Next);
        foreach (var before in context.Heads)
        {
            current.Clear();
            current.Add(before);
            var at = 0;
            // The continuations ascending: each head is carried over the text between one and the next.
            foreach (var h in continuations)
            {
                next.Clear();
                foreach (var range in current)
                    Advance(range, context.Text[at..h], next, context);
                current.Clear();
                context.Normaliser.Normalise(next, current);
                foreach (var range in current)
                    heads.Add(range);
                at = h;
            }
        }
        heads.ToList(result);
        if (result.Count == 0)
            result.Add(HeadRange.Single(""));
        return result;
    }

    /// <summary>Brief T80, item 4, for tests: today's heads, one string each, every continuation read from the last window's start.</summary>
    private static List<HeadRange> TodaysHeads(EscapeContext context, List<int> continuations)
    {
        List<string> heads = [];
        foreach (var h in continuations)
        {
            foreach (var before in context.Heads)
            {
                var head = BlockView.Head(before.At(before.Lo), context.Text[..h]);
                if (!heads.Contains(head))
                    heads.Add(head);
            }
        }
        return heads.Count == 0 ? [HeadRange.Single("")] : [.. heads.Select(HeadRange.Single)];
    }

    /// <summary>
    /// Brief T80, item 4: the heads of <paramref name="range"/> followed by <paramref name="text"/>, into <paramref name="into"/>.
    /// The head of each count follows from the count until a decision of <see cref="BlockView.Head"/> changes with it (the header
    /// is no longer within <see cref="FoldView.RunLimit"/>), and is the same from there on; a range whose ends don't follow so is
    /// halved.
    /// </summary>
    private static void Advance(HeadRange range, ReadOnlySpan<char> text, List<HeadRange> into, EscapeContext context)
    {
        var first = context.Carry(range, range.Lo, text);
        if (range.Lo == range.Hi)
        {
            into.Add(first);
            return;
        }
        var last = context.Carry(range, range.Hi, text);
        if (first == last)
        {
            into.Add(first); // the same head for every count
            return;
        }
        if (first.Unit.Length > 0 && first.SameKind(last) && last.Lo - first.Lo == range.Hi - range.Lo)
        {
            into.Add(first with { Hi = last.Hi }); // each count's own head, as many blank lines more or fewer
            return;
        }
        var middle = range.Lo + (range.Hi - range.Lo) / 2;
        Advance(range with { Hi = middle }, text, into, context);
        Advance(range with { Lo = middle + 1 }, text, into, context);
    }

    /// <summary>
    /// Brief T80, item 4: a set of heads, <c>Prefix + Unit × c + Tail</c> for every count <c>c</c> from <see cref="Lo"/> to
    /// <see cref="Hi"/>; a single head when <see cref="Unit"/> is empty. <see cref="Prefix"/> ends after a line break that follows
    /// a line other than white space, <see cref="Unit"/> is a blank line (spaces and a line break), and <see cref="Tail"/> doesn't
    /// begin with it. A head without blank lines there is a single head, so it is never one range with heads that have some.
    /// </summary>
    internal readonly record struct HeadRange(string Prefix, string Unit, string Tail, int Lo, int Hi)
    {
        public static HeadRange Single(string head) => new(head, "", "", 0, 0);

        /// <summary>The head of count <paramref name="count"/>.</summary>
        public string At(int count)
        {
            if (Unit.Length == 0)
                return Prefix;
            var sb = new System.Text.StringBuilder(Prefix.Length + count * Unit.Length + Tail.Length).Append(Prefix);
            for (var i = 0; i < count; i++)
                sb.Append(Unit);
            return sb.Append(Tail).ToString();
        }

        /// <summary>Brief T80, item 5: <see cref="At"/> written into <paramref name="buffer"/> (grown when short, the old one zeroed), without a string.</summary>
        public ReadOnlySpan<char> At(int count, ref char[] buffer)
        {
            if (Unit.Length == 0)
                return Prefix;
            var length = Prefix.Length + count * Unit.Length + Tail.Length;
            if (buffer.Length < length)
            {
                Array.Clear(buffer);
                buffer = new char[Math.Max(length, 2 * buffer.Length)];
            }
            var into = buffer.AsSpan();
            Prefix.CopyTo(into);
            var at = Prefix.Length;
            for (var i = 0; i < count; i++, at += Unit.Length)
                Unit.CopyTo(into[at..]);
            Tail.CopyTo(into[at..]);
            return buffer.AsSpan(0, length);
        }

        /// <summary>Whether the two are heads of one kind, differing at most in their count.</summary>
        public bool SameKind(HeadRange other) =>
            string.Equals(Prefix, other.Prefix, StringComparison.Ordinal) && string.Equals(Unit, other.Unit, StringComparison.Ordinal)
            && string.Equals(Tail, other.Tail, StringComparison.Ordinal);

        /// <summary>
        /// <paramref name="head"/> as a range of one count: the blank lines right after its last line that isn't white space,
        /// counted, when there are any; otherwise a single head. <see cref="At"/> of the count gives <paramref name="head"/> back.
        /// </summary>
        public static HeadRange Of(string head)
        {
            var span = head.AsSpan();
            var start = span.LastIndexOfAny('\r', '\n') + 1;
            var content = span[..start].TrimEnd(" \r\n").Length;
            if (start == 0 || content == start || span[content] is not ('\r' or '\n'))
                return Single(head);
            var blanks = content + BreakLength(span, content);
            if (blanks >= start)
                return Single(head);
            var unit = span[blanks..];
            var unitLength = unit.IndexOfAny('\r', '\n');
            unitLength += BreakLength(unit, unitLength);
            if (unit[..unitLength].ContainsAnyExcept(" \r\n"))
                return Single(head);
            var count = 0;
            var at = blanks;
            while (at + unitLength <= start && span.Slice(at, unitLength).SequenceEqual(unit[..unitLength]))
            {
                at += unitLength;
                count++;
            }
            return new(head[..blanks], head.Substring(blanks, unitLength), head[at..], count, count);
        }

        /// <summary>The length of the line break at <paramref name="at"/>: CRs and an LF after them, or one CR, or an LF.</summary>
        private static int BreakLength(ReadOnlySpan<char> text, int at)
        {
            if (text[at] == '\n')
                return 1;
            var crs = text[at..].IndexOfAnyExcept('\r');
            return crs < 0 ? text.Length - at : text[at + crs] == '\n' ? crs + 1 : 1;
        }
    }

    /// <summary>Brief T80, item 4: heads, each range's counts merged with those of every range of its kind (no list searched).</summary>
    internal sealed class HeadSet
    {
        private readonly Dictionary<(string Prefix, string Unit, string Tail), List<(int Lo, int Hi)>> _ranges = [];
        private readonly List<(string, string, string)> _order = [];
        private readonly Stack<List<(int Lo, int Hi)>> _free = [];

        /// <summary>Brief T80, item 5: empty again, its lists kept for the next heads.</summary>
        public void Clear()
        {
            foreach (var counts in _ranges.Values)
            {
                counts.Clear();
                _free.Push(counts);
            }
            _ranges.Clear();
            _order.Clear();
        }

        public void Add(HeadRange range)
        {
            var key = (range.Prefix, range.Unit, range.Tail);
            if (!_ranges.TryGetValue(key, out var counts))
            {
                _ranges[key] = counts = _free.Count > 0 ? _free.Pop() : [];
                _order.Add(key);
            }
            counts.Add((range.Lo, range.Hi));
        }

        /// <summary>The heads, each kind's counts as few ranges as cover them, in the order the kinds came.</summary>
        public List<HeadRange> ToList()
        {
            List<HeadRange> result = [];
            ToList(result);
            return result;
        }

        /// <summary>The same, added to <paramref name="result"/>.</summary>
        public void ToList(List<HeadRange> result)
        {
            foreach (var key in _order)
            {
                var counts = _ranges[key];
                counts.Sort();
                var (lo, hi) = counts[0];
                for (var i = 1; i < counts.Count; i++)
                {
                    var (from, to) = counts[i];
                    if (from <= hi + 1)
                        hi = Math.Max(hi, to);
                    else
                    {
                        result.Add(new(key.Item1, key.Item2, key.Item3, lo, hi));
                        (lo, hi) = (from, to);
                    }
                }
                result.Add(new(key.Item1, key.Item2, key.Item3, lo, hi));
            }
        }

        public static List<HeadRange> Normalised(List<HeadRange> ranges)
        {
            List<HeadRange> result = [];
            new HeadSet().Normalise(ranges, result);
            return result;
        }

        /// <summary><paramref name="ranges"/> merged, added to <paramref name="result"/>, with this set as the scratch.</summary>
        public void Normalise(List<HeadRange> ranges, List<HeadRange> result)
        {
            if (ranges.Count < 2)
            {
                result.AddRange(ranges);
                return;
            }
            Clear();
            foreach (var range in ranges)
                Add(range);
            ToList(result);
            Clear();
        }
    }

    /// <summary>#672: the values with indentation of their own that stand in a block in <paramref name="window"/>, printed after <paramref name="head"/>.</summary>
    private void FindInBlocks(ReadOnlySpan<char> head, ReadOnlySpan<char> window, ICollection<StreamMatch> matches, ref Gate gate)
    {
        if (!_folds || !FoldView.HoldsIndentedBreak(window))
            return;
        // The window alone decides: a hit that begins in the head isn't reported.
        if (!IsOpen(window, ref gate))
            return;
        var context = _escape.Value!;
        using var joined = new PooledView(head.Length + window.Length);
        var text = Join(head, window, joined);
        var (lines, indents, groups, hits) = (context.Lines, context.Indents, context.Groups, context.Hits);
        BlockView.Lines(text, lines);
        BlockView.Indentations(text, lines, indents);
        using var pooled = new PooledView(text.Length);
        try
        {
            foreach (var indent in indents)
            {
                BlockView.Groups(text, lines, indent, groups);
                foreach (var group in groups)
                {
                    var view = pooled.Text.AsSpan(0, BlockView.Decode(text, lines, group, indent, pooled.Text, pooled.Start, pooled.End));
                    hits.Clear();
                    _copy.FindMatches(view, hits, FirstBlockOrdinal + indent % BlockOrdinals);
                    _forms.FindMatches(view, hits);
                    foreach (var hit in hits)
                    {
                        if (hit.Length < 1 || hit.Start < 0 || hit.Start + hit.Length > view.Length)
                            continue;
                        var (start, end) = (pooled.Start[hit.Start] - head.Length, pooled.End[hit.Start + hit.Length - 1] - head.Length);
                        if (start < 0 || window[start..end].SequenceEqual(view.Slice(hit.Start, hit.Length)))
                            continue; // begun before the window, or written as it is: the raw matcher's
                        if (end - start > MaxMatchLength)
                            throw new InvalidOperationException(BreakRunMessage);
                        matches.Add(new StreamMatch(start, end - start, hit.Replacement));
                    }
                }
            }
        }
        finally
        {
            hits.Clear();
        }
    }

    /// <summary>
    /// Brief T80, item 4: <see cref="BlocksPendingFrom(ReadOnlySpan{char}, ReadOnlySpan{char})"/> for every head of <paramref name="range"/>. The
    /// count decides one thing there: whether the white space at the end of the head and the window is a run within
    /// <see cref="FoldView.RunLimit"/> (<see cref="FoldView.TrailingRun"/>). The range is split where that changes, and one head of
    /// each part is read.
    /// </summary>
    internal int BlocksPendingFrom(HeadRange range, ReadOnlySpan<char> window)
    {
        if (!_folds || !FoldView.HoldsIndentedBreak(window))
            return window.Length;
        var context = _escape.Value!;
        if (range.Lo == range.Hi)
            return BlocksPendingFrom(context.At(range, range.Lo), window);
        var (lo, hi) = (range.Lo, range.Hi);
        var first = IsRun(range, lo, window, context);
        if (first == IsRun(range, hi, window, context))
            return BlocksPendingFrom(context.At(range, lo), window);
        // The run grows with the count: the first count that is no longer one.
        while (lo + 1 < hi)
        {
            var middle = lo + (hi - lo) / 2;
            if (IsRun(range, middle, window, context) == first)
                lo = middle;
            else
                hi = middle;
        }
        var low = BlocksPendingFrom(context.At(range, range.Lo), window);
        return Math.Min(low, BlocksPendingFrom(context.At(range, hi), window));

        static bool IsRun(HeadRange range, int count, ReadOnlySpan<char> window, EscapeContext context)
        {
            var head = context.At(range, count);
            using var joined = new PooledView(head.Length + window.Length);
            var text = Join(head, window, joined);
            return FoldView.TrailingRun(text) < text.Length;
        }
    }

    /// <summary>
    /// #672: where such a value may have begun that <paramref name="window"/> doesn't hold whole. While every line of it so far
    /// is indented alike, <see cref="FoldedPendingFrom"/> holds it.
    /// </summary>
    internal int BlocksPendingFrom(ReadOnlySpan<char> head, ReadOnlySpan<char> window)
    {
        var pending = window.Length;
        if (!_folds || !FoldView.HoldsIndentedBreak(window))
            return pending;
        var context = _escape.Value!;
        using var joined = new PooledView(head.Length + window.Length);
        var text = Join(head, window, joined);
        var trailing = FoldView.TrailingRun(text);
        var (lines, indents, groups) = (context.Lines, context.Indents, context.Groups);
        BlockView.Lines(text[..trailing], lines);
        BlockView.Indentations(text, lines, indents);
        using var pooled = new PooledView(text.Length + 1);
        foreach (var indent in indents)
        {
            // White space right after a header may be a value's first, more of it in the text to come.
            if (trailing < text.Length && BlockView.EndsInHeader(text[..trailing], indent))
                pending = Math.Min(pending, Math.Max(0, trailing - head.Length));
            BlockView.Groups(text, lines, indent, groups);
            if (groups.Count == 0 || groups[^1].Last != lines.Count - 1)
                continue; // the text to come can't go on with it
            var n = BlockView.Decode(text[..trailing], lines, groups[^1], indent, pooled.Text, pooled.Start, pooled.End);
            var length = n;
            if (trailing < text.Length)
                pooled.Text[length++] = '\n'; // more white space may follow: a value that goes on has this much of it
            var view = pooled.Text.AsSpan(0, length);
            var q = Math.Min(_copy.PendingFrom(view, FirstBlockOrdinal + indent % BlockOrdinals), _forms.PendingFrom(view));
            if (q < length)
                pending = Math.Min(pending, Math.Max(0, (q < n ? pooled.Start[q] : trailing) - head.Length));
        }
        return pending;
    }

    private static ReadOnlySpan<char> Join(ReadOnlySpan<char> head, ReadOnlySpan<char> window, PooledView into)
    {
        head.CopyTo(into.Text);
        window.CopyTo(into.Text.AsSpan(head.Length));
        return into.Text.AsSpan(0, head.Length + window.Length);
    }

    /// <summary>#539: D4 for the view decoded once more: what its hits may still need, as an index into <paramref name="view"/>.</summary>
    /// <param name="rawStart">#675: with <paramref name="rawEnd"/>, <paramref name="view"/>'s map to the raw text; empty: the inner view isn't read folded.</param>
    private int InnerPendingFrom(ReadOnlySpan<char> view, EscapeState state, int ordinal, bool merge, List<(int Start, int End)> runs,
        ReadOnlySpan<int> rawStart = default, ReadOnlySpan<int> rawEnd = default)
    {
        var capacity = state.Carried.Length + view.Length;
        var text = ArrayPool<char>.Shared.Rent(capacity);
        var start = ArrayPool<int>.Shared.Rent(capacity);
        var end = ArrayPool<int>.Shared.Rent(capacity);
        try
        {
            var m = EscapeView.Decode(view, state, text, start, end, [], runs, out var incompleteFrom, out _, merge);
            while (m > 0 && start[m - 1] >= incompleteFrom)
                m--;
            var q = Math.Min(_copy.PendingFrom(text.AsSpan(0, m), ordinal), _forms.PendingFrom(text.AsSpan(0, m)));
            if (!rawStart.IsEmpty)
            {
                using var raw = new PooledView(m); // the inner units' raw spans, to tell the decoded ones
                for (var i = 0; i < m; i++)
                {
                    raw.Start[i] = start[i] < 0 ? -1 : rawStart[start[i]];
                    raw.End[i] = end[i] == 0 ? 0 : rawEnd[end[i] - 1];
                }
                if (MayFoldDecoded(text.AsSpan(0, m), raw.Start, raw.End))
                    q = Math.Min(q, FoldedPendingFrom(text.AsSpan(0, m), decoded: true));
                q = Math.Min(q, EncodedPendingFrom(text.AsSpan(0, m)));
            }
            return q >= m ? incompleteFrom : Math.Max(start[q], 0);
        }
        finally
        {
            ArrayPool<char>.Shared.Return(text, clearArray: true);
            ArrayPool<int>.Shared.Return(start, clearArray: true);
            ArrayPool<int>.Shared.Return(end, clearArray: true);
        }
    }

    /// <summary>
    /// Review r2 (MiMo F1): whether the merged reading of <paramref name="window"/> from <paramref name="state"/> can
    /// differ from the strict one: it needs a CR right after a CR, inside the window or across its start. Otherwise the
    /// merged view is not built, so the common path costs nothing more.
    /// </summary>
    private static bool MayMerge(ReadOnlySpan<char> window, EscapeState state) =>
        window.IndexOf("\r\r", StringComparison.Ordinal) >= 0
        || (state.Kind == EscapeStateKind.InRun && state.AfterCr && window.Length > 0 && window[0] == '\r');

    /// <summary>D8 T2's net: a held tail longer than <see cref="HeldTailLimit"/> throws.</summary>
    private void CheckHeldTail(int length, int pending)
    {
        if (length - pending > HeldTailLimit)
        {
            _escape.Value!.Clear();
            throw new InvalidOperationException(HeldTailMessage);
        }
    }

    /// <summary>
    /// D3 steps 1 and 2: the states other than a fresh start that the previous window's decodings had at a possible
    /// start of <paramref name="window"/>; with a clamp flag when that start is the previous window's end (a Release or
    /// Flush resolved it). The flag stays with a state while the stream continues from the start of the window it began
    /// in (#555): the escape it carries is still the one the release cut, and what follows it may arrive in many reads.
    /// </summary>
    private static List<(ViewState State, bool Clamp)> CandidateStates(EscapeContext context, ReadOnlySpan<char> window)
    {
        var states = context.CandidateStates;
        states.Clear();
        if (!context.Has || context.AllText)
            return states;
        void Add(int h, bool clamp, List<(ViewState State, bool Clamp)> states)
        {
            foreach (var record in context.States)
            {
                var state = record.StateAt(context.Text, h);
                if (state == ViewState.Start)
                    continue;
                // Also when this matcher had nothing pending: the redactor may hold the window for a reason of its own (a
                // plaintext form that could begin there). The price is a mask too many when the output repeats a window
                // that held a value cut by a release.
                var clamped = clamp || (h == 0 && record.Clamp);
                var known = states.Count - 1;
                while (known >= 0 && states[known].State != state)
                    known--;
                if (known < 0)
                    states.Add((state, clamped));
                else if (clamped)
                    states[known] = (state, true); // it reports every hit the unclamped one does
            }
        }
        if (context.Pending < 0)
        {
            Add(context.Text.Length, clamp: true, states);
            return states;
        }
        List<int> continuations = [];
        Continuations(context.Text, window, context.Pending, continuations);
        foreach (var h in continuations)
            Add(h, clamp: false, states);
        return states;
    }

    /// <summary>Every <c>h</c> in <c>[0, maxH]</c> with <c>previous[h..]</c> a prefix of <paramref name="window"/> (the prefix function of the window over the previous window).</summary>
    private static void Continuations(ReadOnlySpan<char> previous, ReadOnlySpan<char> window, int maxH, List<int> result)
    {
        var table = ArrayPool<int>.Shared.Rent(Math.Max(1, window.Length));
        try
        {
            table[0] = 0;
            for (int i = 1, k = 0; i < window.Length; i++)
            {
                while (k > 0 && window[i] != window[k]) k = table[k - 1];
                if (window[i] == window[k]) k++;
                table[i] = k;
            }
            var q = 0;
            for (var i = Math.Max(0, previous.Length - window.Length); i < previous.Length; i++)
            {
                var c = previous[i];
                while (q > 0 && window[q] != c) q = table[q - 1];
                if (window[q] == c) q++;
                if (q == window.Length && i < previous.Length - 1) q = table[q - 1];
            }
            for (var length = q; ; length = table[length - 1])
            {
                if (previous.Length - length <= maxH)
                    result.Add(previous.Length - length);
                if (length == 0)
                    break;
            }
        }
        finally
        {
            ArrayPool<int>.Shared.Return(table, clearArray: true);
        }
    }

    /// <summary>Brief T80, item 4, for tests: this thread's heads of the last window, every count written out, in order.</summary>
    internal List<string> HeadsOfLastWindow()
    {
        List<string> heads = [];
        foreach (var range in _escape.Value!.Heads)
            for (var count = range.Lo; count <= range.Hi; count++)
                heads.Add(range.At(count));
        return heads;
    }

    /// <summary>
    /// Brief T80, item 5, for tests: runs once the window is in this thread's context (its buffers), before the call returns;
    /// a throw there leaves nothing of the window behind.
    /// </summary>
    internal Action? AfterWindowKept { get; set; }

    /// <summary>Brief T80, item 5, for tests: the buffers of this thread's context as they are when called (also after <c>Dispose</c>).</summary>
    internal Func<IEnumerable<char[]>> ThisThreadsBuffers()
    {
        var context = _escape.Value!;
        return context.Buffers;
    }

    /// <summary>Brief T80, item 3R, for tests: this thread's stripped window and buffer of the gate's prefix hashes, as they are when called.</summary>
    internal (Func<char[]> Stripped, Func<ulong[]> Prefix) ThisThreadsGateBuffers()
    {
        var context = _escape.Value!;
        return (() => context.StrippedBuffer, () => context.GatePrefix);
    }

    /// <summary>Brief T80, item 3R, for tests: runs when the gate has opened for a window, before its readings (a reading that throws there).</summary>
    internal Action? AfterGateOpened { get; set; }

    /// <summary>Disposes the raw matcher and the decoded copy, and clears every thread's escape state.</summary>
    public void Dispose()
    {
        foreach (var context in _escape.Values)
            context.Clear();
        _escape.Dispose();
        _copy.Dispose();
        _raw.Dispose();
    }

    /// <summary>#539: where the decoder of the raw text stands, and where the decoder of its view (<see cref="Inner"/>) does.</summary>
    private readonly record struct ViewState(EscapeState Outer, EscapeState Inner)
    {
        public static readonly ViewState Start = new(EscapeState.Start, EscapeState.Start);
    }

    /// <summary>
    /// One decoding of a window: its start state and the state codes that give the state at any of its characters. The
    /// view's text and map are kept only when it was decoded once more. All of it is pooled, and returned cleared.
    /// </summary>
    private sealed class DecodedView(ViewState start, bool clamp, bool merge, bool innerMerge, int windowLength)
    {
        public ViewState Start { get; } = start;
        public bool Clamp { get; } = clamp;
        public bool Merge { get; } = merge;
        public bool InnerMerge { get; } = innerMerge;
        public int[] Codes { get; } = ArrayPool<int>.Shared.Rent(windowLength + 1);
        public char[]? Text;
        public int[]? RawStart, InnerCodes;
        public int Length;

        /// <summary>The pair of states before raw index <paramref name="h"/> of <paramref name="window"/>, the text this decoded.</summary>
        public ViewState StateAt(ReadOnlySpan<char> window, int h)
        {
            var code = Codes[h];
            var outer = EscapeView.StateFromCode(window, Start.Outer, h, code);
            if (InnerCodes is null)
                return new(outer, EscapeState.Start);
            // The inner decoder has read the units before h, or before the escape that h is inside of.
            var before = code == -1 ? int.MinValue : code >= 3 ? code - 3 : h;
            int low = 0, high = Length;
            while (low < high)
            {
                var middle = (low + high) / 2;
                if (RawStart![middle] < before)
                    low = middle + 1;
                else
                    high = middle;
            }
            return new(outer, EscapeView.StateFromCode(Text.AsSpan(0, Length), Start.Inner, low, InnerCodes[low]));
        }

        public void ReturnView()
        {
            if (Text is not null)
                ArrayPool<char>.Shared.Return(Text, clearArray: true);
            if (RawStart is not null)
                ArrayPool<int>.Shared.Return(RawStart, clearArray: true);
            Text = null;
            RawStart = null;
        }

        public void Return()
        {
            ReturnView();
            if (InnerCodes is not null)
                ArrayPool<int>.Shared.Return(InnerCodes, clearArray: true);
            InnerCodes = null;
            ArrayPool<int>.Shared.Return(Codes, clearArray: true);
        }
    }

    /// <summary>
    /// D3: one thread's previous window, its start states with their state codes, and its last hold. Brief T80, item 5: the
    /// window is kept in a buffer of its own, reused (the part a shorter window no longer uses zeroed, the whole buffer when it
    /// grows, all of it in <see cref="Clear"/>), with the lists and buffers of the readings, so that a window without escapes
    /// costs no allocation.
    /// </summary>
    private sealed class EscapeContext
    {
        private char[] _text = new char[256];
        private int _length;
        private char[] _at = new char[64];
        // Brief T80, item 3R: the stripped window and the buffer of its prefix hashes (FingerprintScanner.MayHold zeroes what
        // it writes there); both zero between windows.
        private char[] _stripped = new char[256];
        private int _strippedLength;
        public ulong[] GatePrefix = new ulong[257];

        /// <summary>The last window.</summary>
        public ReadOnlySpan<char> Text => _text.AsSpan(0, _length);

        public bool Has, Gated, AllText = true;
        public int Pending = -1;
        public List<DecodedView> States = [];

        /// <summary>#672: what was printed right before the window (<see cref="BlockView.Head"/>), in each way the window may go on from the last.</summary>
        public List<HeadRange> Heads = [HeadRange.Single("")];

        /// <summary>The heads of the window being read, which become <see cref="Heads"/> when it is kept.</summary>
        public List<HeadRange> NextHeads = [];

        // Reused by the readings of one window (never two at once: one thread's).
        public readonly List<int> Continuations = [];
        public readonly List<(ViewState State, bool Clamp)> CandidateStates = [];
        public readonly List<StreamMatch> Hits = [];
        public readonly HashSet<(int Start, int Length, string Label)> Reported = [];
        public readonly List<BlockView.Line> Lines = [];
        public readonly List<int> Indents = [];
        public readonly List<BlockView.Group> Groups = [];
        public readonly List<HeadRange> Current = [], Next = [];
        public readonly HeadSet HeadSet = new(), Normaliser = new();
        private readonly BlockView.HeadBuffer _head = new();

        /// <summary>
        /// The heads seen, each with its range of one count (<see cref="HeadRange.Of"/>), so that a head seen before costs no
        /// string. A head holds a line's shape only (its spaces, <c>- </c>s and header end) and blank lines, nothing of its text.
        /// </summary>
        private readonly Dictionary<string, HeadRange> _seen = new(StringComparer.Ordinal);

        private const int MaxSeen = 4096;

        /// <summary>
        /// <paramref name="window"/> without CR, LF, space and tab, in the context's buffer (grown when short, the old one zeroed),
        /// valid until <see cref="ClearStripped"/>.
        /// </summary>
        public ReadOnlySpan<char> Strip(ReadOnlySpan<char> window)
        {
            if (_stripped.Length < window.Length)
            {
                Array.Clear(_stripped);
                _stripped = new char[Math.Max(window.Length, 2 * _stripped.Length)];
            }
            var n = 0;
            foreach (var c in window)
                if (!SecretVariants.IsStrippedWhitespace(c))
                    _stripped[n++] = c;
            _strippedLength = n;
            return _stripped.AsSpan(0, n);
        }

        /// <summary>For tests: the stripped window's buffer.</summary>
        public char[] StrippedBuffer => _stripped;

        /// <summary>Zeroes the stripped window.</summary>
        public void ClearStripped()
        {
            _stripped.AsSpan(0, _strippedLength).Clear();
            _strippedLength = 0;
        }

        /// <summary>
        /// The head of <paramref name="count"/> of <paramref name="range"/>, valid until the next call. A longer head's end stays in
        /// the buffer until <see cref="Clear"/>: a head holds a line's shape only, nothing of its text (<see cref="_seen"/>).
        /// </summary>
        public ReadOnlySpan<char> At(HeadRange range, int count) => range.At(count, ref _at);

        /// <summary>The head of <paramref name="count"/> of <paramref name="range"/> followed by <paramref name="text"/>, as a range of one count.</summary>
        public HeadRange Carry(HeadRange range, int count, ReadOnlySpan<char> text)
        {
            var head = _head.Head(At(range, count), text);
            var lookup = _seen.GetAlternateLookup<ReadOnlySpan<char>>();
            if (lookup.TryGetValue(head, out var known))
                return known;
            if (_seen.Count >= MaxSeen)
                _seen.Clear();
            var key = head.ToString();
            return _seen[key] = HeadRange.Of(key);
        }

        /// <summary>
        /// Keeps <paramref name="window"/> as the last one, with <see cref="NextHeads"/> as its heads and <paramref name="states"/>
        /// (none when null). <paramref name="afterKept"/> is the test seam; a throw from it leaves the context cleared.
        /// </summary>
        public void Replace(ReadOnlySpan<char> window, List<DecodedView>? states, bool allText, bool gated, Action? afterKept)
        {
            ReturnStates();
            Keep(window);
            Has = true;
            if (states is not null)
                States = states;
            (Heads, NextHeads) = (NextHeads, Heads);
            NextHeads.Clear();
            AllText = allText;
            Gated = gated;
            Pending = -1;
            if (afterKept is null)
                return;
            try
            {
                afterKept();
            }
            catch
            {
                Clear();
                throw;
            }
        }

        public void Clear()
        {
            ReturnStates();
            Heads.Clear();
            Heads.Add(HeadRange.Single(""));
            NextHeads.Clear();
            _text.AsSpan(0, _length).Clear();
            _length = 0;
            Array.Clear(_at);
            _seen.Clear();
            _head.Clear();
            ClearStripped();
            Array.Clear(GatePrefix);
            Hits.Clear();
            Reported.Clear();
            Has = Gated = false;
            AllText = true;
            Pending = -1;
        }

        /// <summary>For tests: every buffer that holds text of the output, or did.</summary>
        public IEnumerable<char[]> Buffers() => [_text, _at, _stripped, .. _head.Buffers];

        private void ReturnStates()
        {
            foreach (var record in States)
                record.Return();
            States.Clear();
        }

        /// <summary>The window into the text buffer: the part a shorter one no longer uses zeroed, the old buffer when it grows.</summary>
        private void Keep(ReadOnlySpan<char> window)
        {
            if (window.Length > _text.Length)
            {
                Array.Clear(_text);
                _text = new char[Math.Max(window.Length, 2 * _text.Length)];
            }
            else if (window.Length < _length)
                _text.AsSpan(window.Length, _length - window.Length).Clear();
            window.CopyTo(_text);
            _length = window.Length;
        }
    }
}
