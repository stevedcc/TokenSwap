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
/// D4: <see cref="PendingFrom"/> is the minimum of the raw matcher's hold and, per start state, the decoded copy's and
/// the forms' hold over the view up to a trailing incomplete escape, mapped to raw. D5: <see cref="MaxMatchLength"/>
/// bounds a hit spanning no escaped-break run longer than <see cref="EscapeView.BreakRunLimit"/>. D8: a hit longer
/// than that, more than <see cref="EscapeView.BreakRunLimit"/> run characters in the held tail of any view, or a held
/// tail longer than <see cref="HeldTailLimit"/> throw (no output text); RedactingPty's relay then truncates the output
/// (fail closed).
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

    private readonly FingerprintStreamMatcher _raw, _copy;
    private readonly PlaintextFormsMatcher _forms;
    private readonly int _maxStartStates;
    private readonly ThreadLocal<EscapeContext> _escape = new(() => new(), trackAllValues: true);

    private RunOutputMatcher(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> longForms, int maxStartStates)
    {
        _raw = raw;
        _copy = raw.SharingScanners();
        _forms = new PlaintextFormsMatcher(longForms);
        _maxStartStates = maxStartStates;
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
        var context = _escape.Value!;
        var states = CandidateStates(context, window);
        if (states.Count == 0 && !EscapeView.HoldsEscape(window))
        {
            context.Replace(window, [], allText: true, gated: true);
            return;
        }
        if (!states.Exists(s => s.State == EscapeState.Start))
            states.Add((EscapeState.Start, false));
        if (states.Count > _maxStartStates)
        {
            context.Clear();
            throw new InvalidOperationException(StateCapMessage);
        }

        // Review r2 (MiMo F1): per start state the strict reading (the brief's grammar: CR CR LF is two breaks) and, where
        // the window can make them differ, the merged reading (a child's CR LF printed through ONLCR: one break). The
        // text cannot tell which applies, so both are matched: only more masking. The merged view is an extra view of the
        // same start state; the cap counts states, so a window has at most twice the capped number of views.
        List<(EscapeState State, bool Clamp, bool Merge)> views = [];
        foreach (var (state, clamp) in states)
        {
            views.Add((state, clamp, false));
            if (MayMerge(window, state))
                views.Add((state, clamp, true));
        }

        List<(EscapeState Start, bool Clamp, bool Merge, int[] Codes)> recorded = [];
        HashSet<(int Start, int Length, string Label)> reported = [];
        List<StreamMatch> hits = [];
        var allText = true;
        var kept = false;
        try
        {
            foreach (var (state, clamp, merge) in views)
            {
                var capacity = state.Carried.Length + window.Length;
                var codes = ArrayPool<int>.Shared.Rent(window.Length + 1);
                recorded.Add((state, clamp, merge, codes));
                var view = ArrayPool<char>.Shared.Rent(capacity);
                var rawStart = ArrayPool<int>.Shared.Rent(capacity);
                var rawEnd = ArrayPool<int>.Shared.Rent(capacity);
                try
                {
                    var n = EscapeView.Decode(window, state, view, rawStart, rawEnd, codes.AsSpan(0, window.Length + 1), null, out _, out var stateAllText, merge);
                    allText &= stateAllText;
                    hits.Clear();
                    _copy.FindMatches(view.AsSpan(0, n), hits, recorded.Count - 1);
                    _forms.FindMatches(view.AsSpan(0, n), hits);
                    foreach (var hit in hits)
                    {
                        var last = hit.Start + hit.Length - 1;
                        if (hit.Length < 1 || hit.Start < 0 || last >= n)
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
                finally
                {
                    ArrayPool<char>.Shared.Return(view, clearArray: true);
                    ArrayPool<int>.Shared.Return(rawStart, clearArray: true);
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
                foreach (var (_, _, _, codes) in recorded)
                    ArrayPool<int>.Shared.Return(codes, clearArray: true);
                context.Clear();
            }
        }
    }

    public int PendingFrom(ReadOnlySpan<char> window)
    {
        var pending = _raw.PendingFrom(window);
        var context = _escape.Value!;
        var known = context.Has && window.SequenceEqual(context.Text);
        if (known ? context.Gated : !EscapeView.HoldsEscape(window))
        {
            CheckHeldTail(window.Length, pending);
            if (known)
                context.Pending = pending;
            return pending;
        }

        // A window FindMatches did not see is decoded from a fresh start only.
        (EscapeState State, bool Merge)[] states = known
            ? [.. context.States.Select(s => (s.Start, s.Merge))]
            : MayMerge(window, EscapeState.Start) ? [(EscapeState.Start, false), (EscapeState.Start, true)] : [(EscapeState.Start, false)];
        List<List<(int Start, int End)>> runsPerState = [];
        foreach (var (state, merge) in states)
        {
            var capacity = state.Carried.Length + window.Length;
            var view = ArrayPool<char>.Shared.Rent(capacity);
            var rawStart = ArrayPool<int>.Shared.Rent(capacity);
            var rawEnd = ArrayPool<int>.Shared.Rent(capacity);
            try
            {
                List<(int Start, int End)> runs = [];
                var n = EscapeView.Decode(window, state, view, rawStart, rawEnd, [], runs, out var incompleteFrom, out _, merge);
                runsPerState.Add(runs);
                // D4 step 2: the view of window[..k], k the start of a trailing incomplete escape.
                var m = n;
                while (m > 0 && rawStart[m - 1] >= incompleteFrom)
                    m--;
                var q = Math.Min(_copy.PendingFrom(view.AsSpan(0, m), runsPerState.Count - 1), _forms.PendingFrom(view.AsSpan(0, m)));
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
            throw new InvalidOperationException(BreakRunMessage);
        }
    }

    /// <summary>
    /// D3 steps 1 and 2: the states other than a fresh start that the previous window's decodings had at a possible
    /// start of <paramref name="window"/>; with a clamp flag when that start is the previous window's end (a Release or
    /// Flush resolved it). The flag stays with a state while the stream continues from the start of the window it began
    /// in (#555): the escape it carries is still the one the release cut, and what follows it may arrive in many reads.
    /// </summary>
    private static List<(EscapeState State, bool Clamp)> CandidateStates(EscapeContext context, ReadOnlySpan<char> window)
    {
        List<(EscapeState State, bool Clamp)> states = [];
        if (!context.Has || context.AllText)
            return states;
        var previous = context.Text;
        void Add(int h, bool clamp, List<(EscapeState State, bool Clamp)> states)
        {
            foreach (var (start, startClamp, _, codes) in context.States)
            {
                var state = EscapeView.StateFromCode(previous, start, h, codes[h]);
                if (state == EscapeState.Start)
                    continue;
                // Also when this matcher had nothing pending: the redactor may hold the window for a reason of its own (a
                // plaintext form that could begin there). The price is a mask too many when the output repeats a window
                // that held a value cut by a release.
                var clamped = clamp || (h == 0 && startClamp);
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

    /// <summary>D3: one thread's previous window, its start states with their state codes, and its last hold.</summary>
    private sealed class EscapeContext
    {
        public string Text = "";
        public bool Has, Gated, AllText = true;
        public int Pending = -1;
        public List<(EscapeState Start, bool Clamp, bool Merge, int[] Codes)> States = [];

        public void Replace(ReadOnlySpan<char> window, List<(EscapeState Start, bool Clamp, bool Merge, int[] Codes)> states, bool allText, bool gated)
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
            foreach (var (_, _, _, codes) in States)
                ArrayPool<int>.Shared.Return(codes, clearArray: true);
            States = [];
            Text = "";
            Has = Gated = false;
            AllText = true;
            Pending = -1;
        }
    }
}
