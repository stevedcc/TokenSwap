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
/// break with indentation after it. Not combined with escapes.
/// </para>
/// <para>
/// Each thread's state holds output (the last window and its codes) until the next window replaces it or
/// <see cref="Dispose"/> clears it; the views are pooled buffers returned cleared.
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

    /// <summary>The views of <see cref="FoldView"/> have the first ordinals of <see cref="_copy"/>'s, the decoded ones the rest.</summary>
    private const int LiteralOrdinal = (int)FoldReading.Literal, TrimmedOrdinal = (int)FoldReading.Trimmed, FirstDecodedOrdinal = 3;
    private readonly ThreadLocal<EscapeContext> _escape = new(() => new(), trackAllValues: true);

    private RunOutputMatcher(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> longForms, int maxStartStates)
    {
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
    internal static RunOutputMatcher For(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> longForms, int maxStartStates)
    {
        ArgumentNullException.ThrowIfNull(raw);
        ArgumentNullException.ThrowIfNull(longForms);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxStartStates, 1);
        return new RunOutputMatcher(raw, longForms, maxStartStates);
    }

    /// <summary>D5: <c>max(raw, 10m + R(m - 1))</c>, <c>m</c> the longest view match, clamped to <see cref="int.MaxValue"/>.</summary>
    public int MaxMatchLength { get; }

    /// <summary>D8's <c>H = R + 10(m + 512)</c>: the most this matcher ever holds.</summary>
    internal int HeldTailLimit { get; }

    public void FindMatches(ReadOnlySpan<char> window, ICollection<StreamMatch> matches)
    {
        _raw.FindMatches(window, matches);
        FindFolded(window, matches);
        var context = _escape.Value!;
        var states = CandidateStates(context, window);
        if (states.Count == 0 && !EscapeView.HoldsEscape(window))
        {
            context.Replace(window, [], allText: true, gated: true);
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
        HashSet<(int Start, int Length, string Label)> reported = [];
        List<StreamMatch> hits = [];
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
                        Report(view.AsSpan(0, n), ordinal, rawStart, rawEnd, clamp);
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
            context.Replace(window, recorded, allText, gated: false);
            kept = true;
        }
        finally
        {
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
                return allInner;
            }
            finally
            {
                ArrayPool<char>.Shared.Return(text, clearArray: true);
                ArrayPool<int>.Shared.Return(start, clearArray: true);
                ArrayPool<int>.Shared.Return(end, clearArray: true);
            }
        }

        void Report(ReadOnlySpan<char> view, int ordinal, int[] rawStart, int[] rawEnd, bool clamp)
        {
            hits.Clear();
            _copy.FindMatches(view, hits, ordinal);
            _forms.FindMatches(view, hits);
            foreach (var hit in hits)
            {
                var last = hit.Start + hit.Length - 1;
                if (hit.Length < 1 || hit.Start < 0 || last >= view.Length)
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
    }

    public int PendingFrom(ReadOnlySpan<char> window)
    {
        var rawPending = _raw.PendingFrom(window);
        var pending = Math.Min(rawPending, FoldedPendingFrom(window));
        var context = _escape.Value!;
        var known = context.Has && window.SequenceEqual(context.Text);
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
                if (state.Inner != EscapeState.Start || EscapeView.HoldsEscape(view.AsSpan(0, m)))
                {
                    if (!known && !innerMerge && MayMerge(view.AsSpan(0, m), state.Inner))
                        states.Add((state, merge, true));
                    List<(int Start, int End)> innerRuns = [];
                    q = Math.Min(q, InnerPendingFrom(view.AsSpan(0, m), state.Inner, FirstDecodedOrdinal + 2 * index + 1, innerMerge, innerRuns));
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
    private void FindFolded(ReadOnlySpan<char> window, ICollection<StreamMatch> matches)
    {
        var indented = _folds && FoldView.HoldsIndentedBreak(window);
        if (!indented && !FoldView.HoldsDoubledQuote(window))
            return;
        var view = ArrayPool<char>.Shared.Rent(window.Length);
        var rawStart = ArrayPool<int>.Shared.Rent(window.Length);
        var rawEnd = ArrayPool<int>.Shared.Rent(window.Length);
        List<StreamMatch> hits = [];
        HashSet<(int Start, int Length, string Label)> reported = [];
        try
        {
            // Without an indented line break the readings are the same.
            var last = indented && FoldView.HoldsSpaceBeforeBreak(window) ? TrimmedOrdinal : LiteralOrdinal;
            for (var ordinal = indented ? 0 : LiteralOrdinal; ordinal <= last; ordinal++)
            {
                var n = FoldView.Decode(window, (FoldReading)ordinal, view, rawStart, rawEnd);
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
            ArrayPool<char>.Shared.Return(view, clearArray: true);
            ArrayPool<int>.Shared.Return(rawStart, clearArray: true);
            ArrayPool<int>.Shared.Return(rawEnd, clearArray: true);
        }
    }

    /// <summary>
    /// #543: where a value written that way may have begun that <paramref name="window"/> doesn't hold whole. A line break
    /// at its end is read in every way the text to come can decide: as a space, or as one line feed more or less.
    /// </summary>
    private int FoldedPendingFrom(ReadOnlySpan<char> window)
    {
        var indented = _folds && FoldView.HoldsIndentedBreak(window);
        var trailing = _folds ? FoldView.TrailingRun(window) : window.Length;
        // White space at the end may come before a line break, which drops it.
        var trimmedFrom = _folds ? FoldView.TrailingSpace(window) : window.Length;
        var trimmed = trimmedFrom < trailing || (indented && FoldView.HoldsSpaceBeforeBreak(window));
        var pending = window.Length;
        if (!indented && !trimmed && trailing == window.Length && !FoldView.HoldsDoubledQuote(window))
            return pending;
        var view = ArrayPool<char>.Shared.Rent(window.Length + 1);
        var rawStart = ArrayPool<int>.Shared.Rent(window.Length + 1);
        var rawEnd = ArrayPool<int>.Shared.Rent(window.Length + 1);
        try
        {
            for (var ordinal = 0; ordinal <= (trimmed ? TrimmedOrdinal : LiteralOrdinal); ordinal++)
            {
                var tail = ordinal == TrimmedOrdinal ? trimmedFrom : trailing;
                var breaks = FoldView.Breaks(window[tail..]);
                if (ordinal == TrimmedOrdinal && tail < window.Length)
                    breaks = Math.Max(breaks, 1);
                var n = FoldView.Decode(window[..tail], (FoldReading)ordinal, view, rawStart, rawEnd);
                pending = Math.Min(pending, From(breaks, '\n', ordinal));
                if (breaks > 0 && ordinal != LiteralOrdinal)
                    pending = Math.Min(pending, breaks == 1 ? From(1, ' ', ordinal) : From(breaks - 1, '\n', ordinal));

                int From(int units, char unit, int ordinal)
                {
                    view.AsSpan(n, units).Fill(unit);
                    var text = view.AsSpan(0, n + units);
                    var q = Math.Min(_copy.PendingFrom(text, ordinal), _forms.PendingFrom(text));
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

    /// <summary>#539: D4 for the view decoded once more: what its hits may still need, as an index into <paramref name="view"/>.</summary>
    private int InnerPendingFrom(ReadOnlySpan<char> view, EscapeState state, int ordinal, bool merge, List<(int Start, int End)> runs)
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
        List<(ViewState State, bool Clamp)> states = [];
        if (!context.Has || context.AllText)
            return states;
        var previous = context.Text;
        void Add(int h, bool clamp, List<(ViewState State, bool Clamp)> states)
        {
            foreach (var record in context.States)
            {
                var state = record.StateAt(previous, h);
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
            Add(previous.Length, clamp: true, states);
            return states;
        }
        foreach (var h in Continuations(previous, window, context.Pending))
            Add(h, clamp: false, states);
        return states;
    }

    /// <summary>Every <c>h</c> in <c>[0, maxH]</c> with <c>previous[h..]</c> a prefix of <paramref name="window"/> (the prefix function of the window over the previous window).</summary>
    private static List<int> Continuations(string previous, ReadOnlySpan<char> window, int maxH)
    {
        List<int> result = [];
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
        return result;
    }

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
        public ViewState StateAt(string window, int h)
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

    /// <summary>D3: one thread's previous window, its start states with their state codes, and its last hold.</summary>
    private sealed class EscapeContext
    {
        public string Text = "";
        public bool Has, Gated, AllText = true;
        public int Pending = -1;
        public List<DecodedView> States = [];

        public void Replace(ReadOnlySpan<char> window, List<DecodedView> states, bool allText, bool gated)
        {
            Clear();
            Text = window.ToString();
            Has = true;
            States = states;
            AllText = allText;
            Gated = gated;
        }

        public void Clear()
        {
            foreach (var record in States)
                record.Return();
            States = [];
            Text = "";
            Has = Gated = false;
            AllText = true;
            Pending = -1;
        }
    }
}
