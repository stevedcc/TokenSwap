using RedactingPty;
using TswapCore;
using TswapCore.Fingerprints;

namespace TswapCli;

/// <summary>
/// Brief T16-S3: <c>run</c>'s <see cref="IStreamMatcher"/>. It masks every fingerprinted value version of
/// the vault (current and previous, burned ones included) from the keyed fingerprints alone, through a
/// <see cref="FingerprintScanner"/>, with the label <c>run</c> gives its own tokens:
/// <c>[REDACTED: name]</c>, or <c>[REDACTED: name:previous]</c> for a previous value, for every kind of
/// variant. Each thread carries its own <see cref="FingerprintScanner.ScanState"/> (one per decoded view, #547) from one window to
/// the next, so the held end of the output is not hashed and scanned again with every chunk; the state
/// is used only for what the next window has in common with the last (compared as text), so the results
/// are those of a fresh scan, and one matcher still serves both of the pipe runner's drain threads.
/// <para>
/// Brief T30 (#314): a value version shorter than 8 characters is masked only where it stands as a whole
/// word or number (<see cref="TokenBoundary.IsDelimited"/>), the window's edges counting as boundaries: the
/// scanner runs in <see cref="ShortValueMatching.WholeToken"/> mode, and <c>run</c>'s own short values
/// (substituted, <c>--env</c> and file values, every written form and encoding) come as plaintext
/// <em>short forms</em>, matched here rather than as RedactingPty replacements. An occurrence ending at the
/// window's end lies in the held tail and is decided by the next window; the pending point never splits a
/// word it can hold (<see cref="TokenBoundary.HoldOutsideWord"/>), so the next window starts on a word's start.
/// The short forms are held by class as the scanner holds its entries: the trailing run of non-whitespace
/// characters (at most a 256-quantised bound) for forms without whitespace, the 256-quantised bound itself for
/// forms with it (brief T39, #341).
/// </para>
/// <para>
/// Brief T60 (#312), Task 4: values a merge set aside are masked too, labelled <c>[REDACTED: name:discarded]</c>, from a
/// second scanner of their own. Why two: <see cref="FingerprintScanner"/> reports hits of one span once, the first in
/// its tie order (name ordinal), and <c>db:discarded</c> sorts before <c>dbuser</c>; in one scanner a value both hold
/// would reach <see cref="FindMatches"/> only as <c>db:discarded</c>, and no filter here could bring <c>dbuser</c> back.
/// Changing that tie order is <see cref="FingerprintScanner"/>'s own contract (pinned by its tests) and outside brief
/// T60; a later change can put non-<c>:discarded</c> names first there and retire this scanner (controller ruling,
/// code review t4r1). A <c>:discarded</c> match whose start and length equal a non-<c>:discarded</c> match's in the
/// same <see cref="FindMatches"/> call (a scan hit or a short form) is left out, so the label is the other name's
/// whatever order the redactor merges equal matches in. The cost while entries exist: every window is hashed and
/// scanned twice, and each thread carries a second scan state (a copy of its last window); none when no entry exists
/// (the second scanner and its state are made only while entries exist).
/// </para>
/// </summary>
internal sealed class FingerprintStreamMatcher : IStreamMatcher, IDisposable
{
    private const int Quantum = 256;

    private readonly FingerprintScanner _scanner;
    private readonly FingerprintScanner? _discarded;
    private readonly (string Text, string Label)[] _shortForms;
    // Brief T80, item 3R: the short forms with white space, without it (forms of white space only left out), for MayHold.
    private readonly string[] _strippedShortForms;
    // Brief T39 (#341), after T30's amendment A2: how much each class of short forms holds back at most,
    // forms without whitespace and forms with it, each rounded up to a multiple of 256 like the scanner's
    // caps, never a figure derived exactly from a value's length (0: no short forms of that class).
    private readonly int _shortHoldWhitespaceFree, _shortHoldWithWhitespace;
    // Per thread, a scan state per view of the output (#547): the plain window's is the first and only one.
    private readonly ThreadLocal<List<FingerprintScanner.ScanState>> _state = new(() => [], trackAllValues: true);
    // Brief T79 (#686): per thread, the lists of FindMatches, reused from window to window (never shared between threads).
    private readonly ThreadLocal<Scratch> _scratch = new(() => new());
    private readonly ThreadLocal<List<FingerprintScanner.ScanState>>? _discardedState;

    private FingerprintStreamMatcher(FingerprintScanner scanner, FingerprintScanner? discarded, IReadOnlyDictionary<string, string>? shortForms)
    {
        _scanner = scanner;
        _discarded = discarded;
        _discardedState = discarded is null ? null : new(() => [], trackAllValues: true);
        _shortForms = shortForms is null ? [] : [.. shortForms.Where(f => f.Key.Length > 0).Select(f => (f.Key, f.Value))];
        _strippedShortForms = StrippedForms(_shortForms.Select(f => f.Text));
        var longest = _shortForms.Length == 0 ? 0 : _shortForms.Max(f => f.Text.Length);
        // Per class, at least its longest short form is held (an occurrence ending at the window's end waits
        // there for its right neighbour): RoundUp(longest + 1) - 1, which is RoundUp(longest) - 1 unless
        // longest is a multiple of 256, and never less than longest.
        static int Hold(IEnumerable<string> forms)
        {
            var longest = forms.Select(f => f.Length).DefaultIfEmpty(0).Max();
            return longest == 0 ? 0 : (longest + Quantum) / Quantum * Quantum - 1;
        }
        _shortHoldWhitespaceFree = Hold(_shortForms.Select(f => f.Text).Where(t => !t.Any(IsWhitespace)));
        _shortHoldWithWhitespace = Hold(_shortForms.Select(f => f.Text).Where(t => t.Any(IsWhitespace)));
        MaxMatchLength = Math.Max(1, Math.Max(Math.Max(scanner.MaxRawLength, discarded?.MaxRawLength ?? 0), longest));
    }

    /// <summary>
    /// A matcher for every retained version of every record in <paramref name="metadata"/> that has a
    /// fingerprint set, and (brief T60) every value a merge set aside that has one, as <c>name:discarded</c>
    /// (<see cref="VaultView.IndexSets"/>; short ones whole-token only), and for <paramref name="shortForms"/> (text to label),
    /// each matched only where it is delimited. Works only while <paramref name="keys"/> stay undisposed. Brief T60 (#312),
    /// Task 5: <paramref name="extra"/> adds sets that aren't stored (a set computed for a value a merge set aside that has none).
    /// </summary>
    public static FingerprintStreamMatcher For(VaultMetadata metadata, FingerprintKeys keys, IReadOnlyDictionary<string, string>? shortForms = null,
        IEnumerable<(string Name, bool IsPrevious, FingerprintSet Set)>? extra = null)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        // Brief T60 (#312), Task 4: values a merge set aside too, as name:discarded, in a scanner of their own.
        var sets = metadata.Records.SelectMany(VaultView.IndexSets).Concat(extra ?? []).ToList();
        var discarded = sets.Where(s => IsDiscarded(s.Name)).ToList();
        return new FingerprintStreamMatcher(
            FingerprintScanner.Build(sets.Where(s => !IsDiscarded(s.Name)), keys, ShortValueMatching.WholeToken),
            discarded.Count == 0 ? null : FingerprintScanner.Build(discarded, keys, ShortValueMatching.WholeToken),
            shortForms);
    }

    /// <summary>The lists one call of <see cref="FindMatches(ReadOnlySpan{char}, ICollection{StreamMatch}, int)"/> fills, emptied after it.</summary>
    private sealed class Scratch
    {
        public readonly List<FingerprintHit> Hits = [];
        public readonly List<StreamMatch> Found = [];
        public readonly HashSet<(int Start, int Length)> Named = [];
    }

    private FingerprintStreamMatcher(FingerprintStreamMatcher other)
    {
        _scanner = other._scanner;
        _discarded = other._discarded;
        _discardedState = _discarded is null ? null : new(() => [], trackAllValues: true);
        _shortForms = other._shortForms;
        _strippedShortForms = other._strippedShortForms;
        _shortHoldWhitespaceFree = other._shortHoldWhitespaceFree;
        _shortHoldWithWhitespace = other._shortHoldWithWhitespace;
        MaxMatchLength = other.MaxMatchLength;
    }

    /// <summary>
    /// Brief T77 (#528): a new matcher over the same scanners, short forms and holds, with its own per-thread scan states
    /// (the decoded views' text differs from the raw window's), disposed separately. The scanners are not built again.
    /// </summary>
    internal FingerprintStreamMatcher SharingScanners() => new(this);

    /// <summary>The scanner's longest raw span (fold slack included) or the longest short form, at least 1.</summary>
    public int MaxMatchLength { get; }

    /// <summary>#543: whether some value or short form holds white space.</summary>
    internal bool HasValuesWithWhitespace =>
        _scanner.HasValuesWithWhitespace || _discarded is { HasValuesWithWhitespace: true } || _shortHoldWithWhitespace > 0;

    public void FindMatches(ReadOnlySpan<char> window, ICollection<StreamMatch> matches) => FindMatches(window, matches, view: 0);

    /// <summary>
    /// #547: as <see cref="FindMatches(ReadOnlySpan{char}, ICollection{StreamMatch})"/>, carrying the scan from this thread's
    /// last window of the same <paramref name="view"/> (an ordinal). The number never changes the matches, only the speed:
    /// a state is used only when its text continues.
    /// </summary>
    internal void FindMatches(ReadOnlySpan<char> window, ICollection<StreamMatch> matches, int view)
    {
        var scratch = _scratch.Value!;
        var (found, hits, named) = (scratch.Found, scratch.Hits, scratch.Named);
        try
        {
            FindMatches(window, matches, view, found, hits, named);
        }
        finally
        {
            found.Clear();
            hits.Clear();
            named.Clear();
        }
    }

    private void FindMatches(ReadOnlySpan<char> window, ICollection<StreamMatch> matches, int view, List<StreamMatch> found,
        List<FingerprintHit> hits, HashSet<(int, int)> named)
    {
        _scanner.Scan(window, hits, StateOf(_state, view));
        if (_discarded is not null)
            _discarded.Scan(window, hits, StateOf(_discardedState!, view));
        foreach (var hit in hits)
            found.Add(new StreamMatch(hit.Start, hit.Length, Label(hit)));
        // Every delimited occurrence of every short form, overlapping ones included (the redactor merges them).
        foreach (var (text, label) in _shortForms)
        {
            for (var at = window.IndexOf(text, StringComparison.Ordinal); at >= 0;)
            {
                if (TokenBoundary.IsDelimited(window, at, text.Length))
                    found.Add(new StreamMatch(at, text.Length, label));
                var next = window[(at + 1)..].IndexOf(text, StringComparison.Ordinal);
                at = next < 0 ? -1 : at + 1 + next;
            }
        }
        // Brief T60 (#312), Task 4: a value a merge set aside never labels a span another name's match has.
        foreach (var match in found)
        {
            if (!IsDiscardedLabel(match.Replacement))
                named.Add((match.Start, match.Length));
        }
        foreach (var match in found)
        {
            if (!IsDiscardedLabel(match.Replacement) || !named.Contains((match.Start, match.Length)))
                matches.Add(match);
        }
    }

    private static bool IsDiscarded(string name) => name.EndsWith(TswapCore.SecretsDb.DiscardedSuffix, StringComparison.Ordinal);

    private static bool IsDiscardedLabel(string label) =>
        label.EndsWith(TswapCore.SecretsDb.DiscardedSuffix + "]", StringComparison.Ordinal);

    private static FingerprintScanner.ScanState StateOf(ThreadLocal<List<FingerprintScanner.ScanState>> states, int view)
    {
        var own = states.Value!;
        while (own.Count <= view)
            own.Add(new());
        return own[view];
    }

    public int PendingFrom(ReadOnlySpan<char> window) => PendingFrom(window, view: 0);

    /// <summary>#547: the hold, remembered for the next window of the same <paramref name="view"/>.</summary>
    internal int PendingFrom(ReadOnlySpan<char> window, int view)
    {
        var n = window.Length;
        var pending = _scanner.PendingFrom(window, StateOf(_state, view));
        if (_discarded is not null)
            pending = Math.Min(pending, _discarded.PendingFrom(window, StateOf(_discardedState!, view)));
        // Brief T39: an occurrence of a form without whitespace that reaches the window's end lies inside the
        // trailing non-whitespace run, so holding from that run's start (or the class's bound, when the run is
        // longer) keeps it whole; a window that ends in a line break holds nothing for this class.
        if (_shortHoldWhitespaceFree > 0)
            pending = Math.Min(pending, Math.Max(TrailingNonWhitespace(window), n - _shortHoldWhitespaceFree));
        if (_shortHoldWithWhitespace > 0)
            pending = Math.Min(pending, Math.Max(0, n - _shortHoldWithWhitespace));
        if (_scanner.MaxRawLength > 0 || (_discarded?.MaxRawLength ?? 0) > 0 || _shortForms.Length > 0)
            pending = TokenBoundary.HoldOutsideWord(window, pending);
        return pending;
    }

    /// <summary>#547: this thread's next plain window is expected to start at <paramref name="start"/> of its last one.</summary>
    internal void ExpectNextFrom(int start)
    {
        StateOf(_state, 0).ExpectFrom(start);
        if (_discardedState is not null)
            StateOf(_discardedState, 0).ExpectFrom(start);
    }

    /// <summary>Clears every thread's carried state (the last window's text is output) once the run is over.</summary>
    public void Dispose()
    {
        foreach (var state in _state.Values.Concat(_discardedState?.Values ?? []).SelectMany(own => own))
            state.Clear();
        _state.Dispose();
        _discardedState?.Dispose();
        _scratch.Dispose();
    }

    /// <summary>
    /// The whitespace <see cref="SecretVariants"/> strips: CR, LF, space, tab (<see cref="SecretVariants.IsStrippedWhitespace"/>,
    /// as <c>FingerprintScanner.IsWhitespace</c>). The class of a short form and the trailing run read this one set.
    /// </summary>
    private static bool IsWhitespace(char c) => SecretVariants.IsStrippedWhitespace(c);

    /// <summary>
    /// Brief T80 (#686), item 3R: whether a reading that changes only white space of a text may hold a value or short form of
    /// this matcher, asked of the text without CR, LF, space and tab: either scanner's <see cref="WhiteSpaceGate.Match"/> or
    /// <see cref="WhiteSpaceGate.Always"/>, or a short form with white space whose stripped text is in <paramref name="stripped"/>.
    /// <paramref name="prefix"/> is the caller's buffer for the prefix hashes (<see cref="FingerprintScanner.MayHold"/>).
    /// </summary>
    public bool MayHold(ReadOnlySpan<char> stripped, ref ulong[] prefix)
    {
        if (_scanner.MayHold(stripped, ref prefix) != WhiteSpaceGate.No)
            return true;
        if (_discarded is not null && _discarded.MayHold(stripped, ref prefix) != WhiteSpaceGate.No)
            return true;
        foreach (var form in _strippedShortForms)
            if (stripped.IndexOf(form, StringComparison.Ordinal) >= 0)
                return true;
        return false;
    }

    /// <summary>Brief T80: the forms with white space, without it; one of white space only strips to nothing and is left out (it would always match).</summary>
    internal static string[] StrippedForms(IEnumerable<string> forms) =>
        [.. forms.Where(f => f.Any(IsWhitespace)).Select(f => string.Concat(f.Where(c => !IsWhitespace(c)))).Where(f => f.Length > 0).Distinct()];

    /// <summary>The start of the trailing run of characters other than whitespace (the text's length when it ends in whitespace).</summary>
    private static int TrailingNonWhitespace(ReadOnlySpan<char> text)
    {
        var start = text.Length;
        while (start > 0 && !IsWhitespace(text[start - 1])) start--;
        return start;
    }

    private static string Label(FingerprintHit hit) =>
        hit.IsPrevious ? $"[REDACTED: {Validation.Printable(hit.Name)}:previous]" : $"[REDACTED: {Validation.Printable(hit.Name)}]";
}
