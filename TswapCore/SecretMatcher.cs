using System.Text;
using System.Text.RegularExpressions;
using TswapCore.Fingerprints;

namespace TswapCore;

/// <summary>
/// Brief T16-S2: the engine of <c>redact</c> and <c>tocomment</c>. It finds secret values from their
/// keyed fingerprints alone (<see cref="FingerprintIndex"/>), so no value is decrypted, and replaces
/// them as the plaintext engine did, with three differences by design: nothing is matched inside
/// text it inserted (a value can never corrupt another's label or marker); <c>tocomment</c>'s quote,
/// boundary and marker checks see the original neighbours; <c>redact</c> scans the whole text, so a
/// multi-line value (a PEM key) is masked across lines.
/// <para>
/// Selection keeps today's order exactly: entries (one per matched text, token and variant) by
/// matched length descending, then the matched text ordinally, then live before burned, then token,
/// then match type; each entry's occurrences left to right, an occurrence taken when it overlaps
/// neither a span taken before nor that entry's previous taken occurrence (what one
/// <c>Regex.Replace</c> per entry did, minus matches in inserted text). All taken spans are then
/// replaced in one pass. A <c>name:previous</c> entry always counts as live, as it always has.
/// </para>
/// <para>
/// Brief T30 (#314): in <c>redact</c> a value version shorter than <see cref="Validation.ShortValueLength"/>
/// is matched, in every form, only where it stands as a whole word or number
/// (<see cref="TokenBoundary.IsDelimited"/>, neighbours read in the input); longer values anywhere.
/// </para>
/// </summary>
/// <param name="index">The fingerprints of every value version to recognise.</param>
/// <param name="burned">Names whose current value has an outstanding burn (they lose ties to a live name).</param>
public sealed class SecretMatcher(FingerprintIndex index, IReadOnlySet<string> burned)
{
    private readonly record struct Entry(int Length, string Text, bool Burned, string Token, MatchType Type, VariantKind Kind);

    /// <summary>A taken occurrence; <see cref="Token"/> and <see cref="Kind"/> are its entry's (brief T22).</summary>
    private sealed record Span(int Start, int End, string Replacement, string Token, VariantKind Kind);

    /// <summary>
    /// <c>redact</c>: every recognised value in <paramref name="content"/> replaced by its label, then every
    /// <c>\r\n</c> left in the output turned into <c>\n</c>. Brief T50a (#398): values are matched on the raw
    /// content and on its line-ending views (T50a), and with every line break written as <c>\n</c>,
    /// <c>\r\n</c> or <c>\r</c> (brief T65, #434) (<see cref="ViewHits"/>), so a value is found whatever its line
    /// endings and the file's; the raw span is what is replaced. #538: a value spelled with JSON or YAML escapes too.
    /// </summary>
    public string Redact(string content)
    {
        var taken = Select(content);
        return Replace(content, taken).Replace("\r\n", "\n");
    }

    /// <summary>Brief B6: one span <see cref="Redact"/> would replace, with its token (NAME, NAME:previous or NAME:discarded) and kind.</summary>
    public readonly record struct MatchedSpan(int Start, int End, string Token, VariantKind Kind);

    /// <summary>Brief B6: the spans <see cref="Redact"/> replaces in <paramref name="content"/>, left to right (its own selection).</summary>
    /// <param name="decodeEscapes">
    /// False for text that was decoded already (a YAML or JSON scalar's value): #538 decodes once, and a value escaped twice
    /// is one <c>redact</c> doesn't label (#539).
    /// </param>
    public IReadOnlyList<MatchedSpan> Matches(string content, bool decodeEscapes = true) =>
        [.. Select(content, decodeEscapes: decodeEscapes).Values.Select(static s => new MatchedSpan(s.Start, s.End, s.Token, s.Kind))];

    /// <summary>Brief B6: <see cref="Redact"/> with every value version matched anywhere, short ones included: for names (D11).</summary>
    public string RedactName(string text) => Replace(text, Select(text, wholeTokenShortValues: false)).Replace("\r\n", "\n");

    /// <summary>
    /// A hit with the text it matched (in its view) and its span in the raw text. <c>Neighbours</c>: the text and span a
    /// short value's boundaries are read in when that isn't the raw text (a decoded view, <see cref="AddDecodedHits"/>).
    /// </summary>
    private readonly record struct ViewHit(FingerprintHit Hit, string Text, int RawStart, int RawEnd,
        (string Text, int Start, int Length)? Neighbours = null);

    /// <summary>The hits of <paramref name="text"/> itself, each with its own span.</summary>
    private List<ViewHit> RawHits(string text) =>
        [.. index.Scan(text).Select(hit => new ViewHit(hit, text.Substring(hit.Start, hit.Length), hit.Start, hit.Start + hit.Length))];

    /// <summary>
    /// Brief T50a (#398): the hits of <paramref name="text"/> in its raw form, its folded view and its unfolded
    /// view (<see cref="LineEndingViews"/>), each with its raw span; with <paramref name="anyLineBreak"/> (brief T65,
    /// #434: <c>redact</c>, not <c>tocomment</c>) also in the views with every line break written as <c>\n</c>,
    /// <c>\r\n</c> or <c>\r</c>, each scanned only when it can differ from the views before it. A view's hit is kept
    /// only when its raw span isn't empty and the raw text over it differs from the hit's text (any other is the raw
    /// view's hit again).
    /// </summary>
    private List<ViewHit> ViewHits(string text, bool anyLineBreak)
    {
        // The view order is load-bearing: raw, folded, unfolded, then \n, \r\n, \r. Entries keeps the first span per
        // raw start, so an earlier view's span wins. For abc def-gh\r in x: abc def-gh\n the unfolded view gives
        // [3, 13) and the \r view [3, 14); the unfolded span wins and the line feed stays (LineEndingRedactTests,
        // x: [REDACTED: s]\n). Each view costs a transient 2n characters and 4n ints per file (unpooled, like the two
        // views above), freed when the call returns: fine for the config files redact reads.
        var hits = RawHits(text);
        if (LineEndingViews.HasCrLf(text))
            AddViewHits(text, text.Length, LineEndingViews.Fold, hits);
        if (LineEndingViews.HasBareLf(text))
            AddViewHits(text, 2 * text.Length, LineEndingViews.Unfold, hits);
        if (anyLineBreak)
        {
            if (LineEndingViews.HasLoneCr(text))
            {
                AddViewHits(text, 2 * text.Length, static (t, v, s, e) => LineEndingViews.WriteBreaks(t, "\n", v, s, e), hits);
                AddViewHits(text, 2 * text.Length, static (t, v, s, e) => LineEndingViews.WriteBreaks(t, "\r\n", v, s, e), hits);
            }
            if (text.Contains('\n'))
                AddViewHits(text, 2 * text.Length, static (t, v, s, e) => LineEndingViews.WriteBreaks(t, "\r", v, s, e), hits);
        }
        return hits;
    }

    private delegate int ViewBuilder(ReadOnlySpan<char> text, Span<char> view, Span<int> rawStart, Span<int> rawEnd);

    private void AddViewHits(string text, int capacity, ViewBuilder build, List<ViewHit> hits)
    {
        var view = new char[capacity];
        var rawStart = new int[capacity];
        var rawEnd = new int[capacity];
        var m = build(text, view, rawStart, rawEnd);
        var viewText = new string(view, 0, m);
        foreach (var hit in index.Scan(viewText))
        {
            var start = rawStart[hit.Start];
            var end = rawEnd[hit.Start + hit.Length - 1];
            if (end <= start)
                continue;
            var hitText = viewText.Substring(hit.Start, hit.Length);
            // Brief T65 (#434): the raw view's hit again when the raw text over the span is the hit's own text. For
            // the folded and unfolded views that is when the lengths agree; a new view can keep the length (a lone
            // \r written as \n), so the text decides.
            if (text.AsSpan(start, end - start).SequenceEqual(hitText))
                continue;
            hits.Add(new ViewHit(hit, hitText, start, end));
        }
    }

    /// <summary>
    /// #538: the hits of <paramref name="text"/> with JSON's and YAML's double-quoted escapes and YAML's escaped line
    /// breaks decoded once (<see cref="EscapeView"/>, as <c>run</c> does), in every line-ending view of the decoded text,
    /// each mapped back to the raw span of its first and last character. Both readings of CR CR LF, where they can differ.
    /// A short value's neighbours are the decoded ones: in <c>\nab</c> the character before <c>ab</c> is a line feed.
    /// </summary>
    /// <param name="encodings">#690: whether what stands encoded in the decoded text is found too (<see cref="AddEncodedHits"/>).</param>
    private void AddDecodedHits(string text, List<ViewHit> hits, bool encodings = false)
    {
        if (!EscapeView.HoldsEscape(text))
            return;
        Decoded(mergeCrCrLf: false);
        if (text.Contains("\r\r\n", StringComparison.Ordinal))
            Decoded(mergeCrCrLf: true);

        void Decoded(bool mergeCrCrLf)
        {
            var view = new char[text.Length];
            var rawStart = new int[text.Length];
            var rawEnd = new int[text.Length];
            var n = EscapeView.Decode(text, EscapeState.Start, view, rawStart, rawEnd, [], null, out _, out _, mergeCrCrLf);
            var viewText = new string(view, 0, n);
            foreach (var (hit, matched, start, end, _) in ViewHits(viewText, anyLineBreak: true))
            {
                // One without an escape in it is a raw hit again, with the same span: Entries keeps the first. It is added
                // all the same: for a short value the escape beside it can decide whether it stands alone.
                hits.Add(new ViewHit(hit, matched, rawStart[start], rawEnd[end - 1], (viewText, start, end - start)));
            }
            if (encodings)
                AddEncodedHits(viewText, rawStart, rawEnd, hits);
        }
    }

    /// <summary>#690: the hits of <paramref name="text"/> in each encoding <c>run</c> undoes: URL, Basic credentials, HTML entities, a shell's quoted <c>'</c>.</summary>
    private void AddEncodedHits(string text, int[]? rawStart, int[]? rawEnd, List<ViewHit> hits)
    {
        AddUrlHits(text, rawStart, rawEnd, hits);
        AddBasicHits(text, rawStart, rawEnd, hits);
        if (HtmlView.Holds(text))
            AddOnce(static (t, v, s, e) => HtmlView.Decode(t, v, s, e, out _));
        if (ShellQuoteView.Holds(text))
            AddOnce(static (t, v, s, e) => ShellQuoteView.Decode(t, v, s, e, out _));

        void AddOnce(ViewBuilder decode)
        {
            var (view, starts, ends) = (new char[text.Length], new int[text.Length], new int[text.Length]);
            var viewText = new string(view, 0, decode(text, view, starts, ends));
            foreach (var (hit, matched, start, end, _) in ViewHits(viewText, anyLineBreak: true))
            {
                var (first, last) = (starts[start], ends[end - 1]);
                hits.Add(new ViewHit(hit, matched, rawStart?[first] ?? first, rawEnd?[last - 1] ?? last, (viewText, start, end - start)));
            }
        }
    }

    /// <summary>#690: HTTP Basic credentials that hold a value (<see cref="BasicCredentials"/>), each hit over the whole base64 (of several the longest wins, as anywhere).</summary>
    private void AddBasicHits(string text, int[]? rawStart, int[]? rawEnd, List<ViewHit> hits)
    {
        for (var from = 0; BasicCredentials.Next(text, ref from, out var start, out var end);)
        {
            if (!BasicCredentials.TryDecode(text.AsSpan(start, end - start), out var credentials))
                continue;
            foreach (var (hit, matched, first, last, _) in ViewHits(credentials, anyLineBreak: true))
                hits.Add(new ViewHit(hit, matched, rawStart?[start] ?? start, rawEnd?[end - 1] ?? end, (credentials, first, last - first)));
        }
    }

    /// <summary>
    /// #690: the hits of <paramref name="text"/> with URL encoding undone (<see cref="UrlView"/>, as <c>run</c> does) once and, where
    /// that holds some again, twice; <c>+</c> as itself and as a space. Mapped to the raw text by <paramref name="rawStart"/> and
    /// <paramref name="rawEnd"/> (null: <paramref name="text"/> is it).
    /// </summary>
    private void AddUrlHits(string text, int[]? rawStart, int[]? rawEnd, List<ViewHit> hits, bool again = false)
    {
        foreach (var plus in (ReadOnlySpan<bool>)[false, true])
        {
            if (!(plus ? text.Contains('+') : UrlView.HoldsEncoded(text)))
                continue;
            var view = new char[text.Length];
            var starts = new int[text.Length];
            var ends = new int[text.Length];
            var n = UrlView.Decode(text, plus, view, starts, ends, out _);
            for (var i = 0; i < n && rawStart is not null; i++)
                (starts[i], ends[i]) = (rawStart[starts[i]], rawEnd![ends[i] - 1]);
            var viewText = new string(view, 0, n);
            foreach (var (hit, matched, start, end, _) in ViewHits(viewText, anyLineBreak: true))
                hits.Add(new ViewHit(hit, matched, starts[start], ends[end - 1], (viewText, start, end - start)));
            if (!again && !plus)
                AddUrlHits(viewText, starts, ends, hits, again: true);
        }
    }

    /// <summary>
    /// <c>tocomment</c>: every recognised value (with its quotes and an existing marker) replaced by
    /// <c>""  # tswap: name</c>, line by line, where it is a whole value <c>apply</c> fills back (brief T50b), and
    /// the base64-looking continuation lines of a replaced value removed, or commented out when it holds a stored value
    /// (brief T63, #419). Returns the content (LF) and every changed line.
    /// </summary>
    public (string Content, IReadOnlyList<LineDiff> Changes) ToComment(string content)
    {
        var report = ToCommentReport(content);
        return (report.Content, report.Changes);
    }

    /// <summary>Brief T22 (#319): <see cref="ToComment"/> plus the lines it left unchanged (see <see cref="ToCommentReport"/>).</summary>
    public (string Content, IReadOnlyList<LineDiff> Changes, IReadOnlyList<UnreplacedLine> Unreplaced) ToCommentReporting(string content)
    {
        var report = ToCommentReport(content);
        return (report.Content, report.Changes, report.Unreplaced);
    }

    /// <summary>
    /// <c>tocomment</c>'s full report.
    /// <para>
    /// Brief T50b (#394): an occurrence (what <see cref="SelectToComment"/> finds) is replaced only where
    /// <see cref="ToCommentProcessor.FillsBack"/> holds on the original line; every other one stays and is reported
    /// as a <see cref="SkippedValue"/> (<see cref="SkippedReason.NotWholeValue"/>) unless a replacement overlaps it.
    /// </para>
    /// <para>
    /// Brief T22 (#319): a marker is filled with a value's plain form, so on a line of YAML block-scalar content
    /// (<see cref="ToCommentProcessor.BlockScalarContent"/>) holding an encoded occurrence (base64, base64url,
    /// whitespace-stripped; the rule's rejected ones included) the whole line stays as it is, each encoded token
    /// reported once per line (<see cref="UnreplacedLine"/>) and, since T50b, each plain occurrence on it as a
    /// <see cref="SkippedValue"/> (<see cref="SkippedReason.InBlockScalar"/>). The adoption of a whole block (T20) is
    /// unchanged.
    /// </para>
    /// <para>
    /// Brief T50b Task 3 (#399): first, values with a line break are found on the raw content and its line-ending views
    /// (<see cref="SelectMultiLine"/>); each is decided when the loop reaches its first line: replaced as one
    /// <see cref="MultiLineDiff"/> when the rule holds around it and none of its lines is block content, dropped with a
    /// block T20 adopted, otherwise left (reported over its lines unless a replacement overlaps it) while its lines go
    /// through the line path.
    /// </para>
    /// <para>
    /// The base64-looking continuation lines of a replaced value are removed, or commented out when it holds a stored
    /// value (brief T63, #419): <c># </c> after the line's indentation, a <see cref="CommentedLineDiff"/> and a
    /// <see cref="SkippedReason.ContinuationLine"/> per token; in block-scalar content such a line stays as it is
    /// (<see cref="SkippedReason.InBlockScalar"/>).
    /// </para>
    /// </summary>
    public ToCommentReport ToCommentReport(string content)
    {
        var lines = content.Replace("\r\n", "\n").Split('\n');
        var blockContent = ToCommentProcessor.BlockScalarContent(lines);
        // Brief T50b Task 3: line i of 'lines' starts at lineStarts[i] in the raw content (only a final '\r' differs).
        List<int> lineStarts = [0];
        for (var at = content.IndexOf('\n'); at >= 0; at = content.IndexOf('\n', at + 1))
            lineStarts.Add(at + 1);
        var multiLine = SelectMultiLine(content, lineStarts, discarded: false);
        // Brief T60 (#312), R26: the multi-line occurrences of values a merge set aside, out of the selection above, but
        // their lines are multi-line lines all the same (the T50b guard ends a continuation run there).
        var discardedMultiLine = SelectMultiLine(content, lineStarts, discarded: true);
        Dictionary<int, MultiLineOccurrence> startingAt = multiLine.ToDictionary(static o => o.First);
        HashSet<int> multiLineLines = [.. multiLine.Concat(discardedMultiLine).SelectMany(static o => Enumerable.Range(o.First, o.Last - o.First + 1))];
        List<(MultiLineOccurrence Occurrence, SkippedReason Reason)> left = [];
        List<(int Start, int End)> replacedRanges = [];
        bool InsideLeft(int start, int end) => left.Exists(l => l.Occurrence.Start <= start && end <= l.Occurrence.End);
        // Brief T60, R26: T20 blocks equal only to values a merge set aside, left in place and reported once: their
        // content lines and raw range, and the token.
        List<(int FirstLine, int LastLine, int Start, int End, string Token)> setAsideBlocks = [];
        // Controller ruling (T60 Task 4 r3): a value's one-line SetAside reports wait for the multi-line decision below
        // (with the raw span of the hit), so one lying wholly inside a reported multi-line occurrence of its own token
        // is folded into that report instead of reported again.
        List<(SkippedValue Report, int Start, int End)> lineSetAside = [];
        // Code review t4r8 (MiMo Minor 2): the raw span of every other one-line report of a value (NotWholeValue,
        // InBlockScalar, UnreplacedLine), so the safety net can fold the ones inside its occurrence. Keyed by reference
        // (code review t4r9, MiMo Minor 3): two equal reports are two; a struct report type would not compile here.
        var lineSpans = new LineSpans();
        void SetAsideOnLine(int line, string token, int start, int end) =>
            lineSetAside.Add((new SkippedValue(line + 1, line + 1, token, SkippedReason.SetAside), start, end));
        bool InOwnBlock(int line, string token) =>
            setAsideBlocks.Exists(b => b.Token == token && b.FirstLine <= line && line <= b.LastLine);

        List<LineDiff> diffs = [];
        List<UnreplacedLine> unreplaced = [];
        List<SkippedValue> skipped = [];
        SortedSet<string> replacedNames = new(StringComparer.Ordinal);
        HashSet<int> linesToRemove = [];
        HashSet<int> mergedLines = [];
        // Brief T63 (#419): continuation lines kept because they hold a stored value (commented out, or as they are in
        // block content); already reported, so the main loop leaves them alone.
        HashSet<int> keptContinuations = [];
        for (var i = 0; i < lines.Length; i++)
        {
            var multi = startingAt.GetValueOrDefault(i);
            if (linesToRemove.Contains(i))
            {
                // Removed by a T20 adoption above: the adoption replaced that block, the occurrence goes with it.
                // Removed by a multi-line replacement: it can't be replaced on a line that no longer exists.
                if (multi is not null && mergedLines.Contains(i))
                    left.Add((multi, BlockReason(multi, blockContent)));
                continue;
            }
            if (keptContinuations.Contains(i))
                continue;
            var original = lines[i];
            if (multi is not null)
            {
                if (MultiLineReplacement(multi, lines, lineStarts, blockContent) is { } after)
                {
                    diffs.Add(new MultiLineDiff(i + 1, multi.Last + 1, string.Join('\n', lines[i..(multi.Last + 1)]), after));
                    replacedNames.Add(BaseName(multi.Token));
                    replacedRanges.Add((multi.Start, multi.End));
                    // What the line path's finder sees in the kept text: before the value on line a, after it (and after
                    // the marker it consumed) on line b.
                    ReportKept(original[..(multi.Start - lineStarts[i])], i, lineStarts[i], skipped, lineSpans, SetAsideOnLine);
                    ReportKept(lines[multi.Last][(multi.MarkerEnd - lineStarts[multi.Last])..], multi.Last, multi.MarkerEnd, skipped, lineSpans, SetAsideOnLine);
                    // Brief T60, R26 (GLM r16 M-2): a value a merge set aside that crosses the edge of the removed text.
                    ReportCrossing(lines, lineStarts, i, multi.Last, multi.Start, multi.MarkerEnd, SetAsideOnLine);
                    lines[i] = after;
                    for (var j = i + 1; j <= multi.Last; j++)
                    {
                        linesToRemove.Add(j);
                        mergedLines.Add(j);
                    }
                    continue;
                }
                left.Add((multi, BlockReason(multi, blockContent)));
            }
            // Brief T20 (#315): a literal block scalar holding exactly one stored value is adopted whole.
            // Controller ruling (T60 Task 4 r6): a block tswap doesn't read as a whole is reported, never silent.
            var literal = ToCommentProcessor.LiteralBlockAt(lines, i, out var ambiguous);
            if (ambiguous)
                skipped.Add(new SkippedValue(i + 1, i + 1, "", SkippedReason.AmbiguousBlock));
            else if (literal is null && ToCommentProcessor.IsUnreadBlockHeader(lines, i, blockContent))
                skipped.Add(new SkippedValue(i + 1, i + 1, "", SkippedReason.UnreadBlockHeader));
            if (literal is { } block && WholeValueToken(block.Candidate) is { } token)
            {
                var blockEnd = block.EndLine < lineStarts.Count ? lineStarts[block.EndLine] : content.Length;
                if (IsDiscarded(token))
                {
                    // Brief T60, R22 and R26: equal only to values a merge set aside: left in place, reported once over its
                    // content lines as the ordinally first token; its lines then go through the line path as before.
                    skipped.Add(new SkippedValue(block.FirstLine + 1, block.EndLine, token, SkippedReason.SetAside));
                    setAsideBlocks.Add((block.FirstLine, block.EndLine - 1, lineStarts[block.FirstLine], blockEnd, token));
                }
                else
                {
                    var keyLine = $"{block.Indent}{block.Key} {ToCommentProcessor.Replacement(token)}";
                    // Brief T60, R26: a value a merge set aside crossing the edge of the replaced lines (none can today).
                    ReportCrossing(lines, lineStarts, i, block.EndLine - 1, lineStarts[i], blockEnd, SetAsideOnLine);
                    diffs.Add(new LineDiff(i + 1, original, keyLine));
                    replacedNames.Add(BaseName(token));
                    replacedRanges.Add((lineStarts[i], blockEnd));
                    lines[i] = keyLine;
                    for (var j = block.FirstLine; j < block.EndLine; j++)
                    {
                        linesToRemove.Add(j);
                        diffs.Add(new BlockLineDiff(j + 1, lines[j]));
                    }
                    continue;
                }
            }
            var (taken, rejected) = SelectToComment(original);
            var offset = lineStarts[i];
            // Brief T60, R26: the line's occurrences of values a merge set aside, decided before the exits below.
            ReportSetAside(original, i, offset, taken, rejected, blockContent[i], InsideLeft, InOwnBlock, SetAsideOnLine);
            if (taken.Count == 0 && rejected.Count == 0)
                continue;
            if (blockContent[i] && EncodedTokens([.. taken.Values, .. rejected]) is [_, ..] encoded)
            {
                foreach (var t in encoded)
                {
                    var line = new UnreplacedLine(i + 1, t);
                    unreplaced.Add(line);
                    var mine = taken.Values.Concat(rejected).Where(sp => sp.Token == t && sp.Kind.BaseKind() != VariantKind.Plain).ToList();
                    lineSpans.Unreplaced[line] = (offset + mine.Min(static sp => sp.Start), offset + mine.Max(static sp => sp.End));
                }
                // Brief T50b: the plain occurrences on a line T22 keeps whole are left too, none silently.
                foreach (var span in taken.Values.Concat(rejected).Where(static s => s.Kind.BaseKind() == VariantKind.Plain))
                {
                    if (!InsideLeft(offset + span.Start, offset + span.End))
                    {
                        var report = new SkippedValue(i + 1, i + 1, span.Token, SkippedReason.InBlockScalar);
                        skipped.Add(report);
                        lineSpans.Skipped[report] = (offset + span.Start, offset + span.End);
                    }
                }
                continue;
            }
            foreach (var span in Reportable(rejected, taken))
            {
                if (!InsideLeft(offset + span.Start, offset + span.End))
                {
                    var report = new SkippedValue(i + 1, i + 1, span.Token, SkippedReason.NotWholeValue);
                    skipped.Add(report);
                    lineSpans.Skipped[report] = (offset + span.Start, offset + span.End);
                }
            }
            if (taken.Count == 0)
                continue;
            foreach (var span in taken.Values)
            {
                replacedNames.Add(BaseName(span.Token));
                replacedRanges.Add((offset + span.Start, offset + span.End));
            }
            var current = Replace(original, taken);
            diffs.Add(new LineDiff(i + 1, original, current));
            lines[i] = current;
            foreach (var j in ToCommentProcessor.ContinuationLines(lines, i, original))
            {
                // Brief T50b: never a line holding part of a multi-line occurrence.
                if (multiLineLines.Contains(j))
                    break;
                // Brief T22: a content line holding an encoded occurrence stays (and is reported in its turn).
                if (blockContent[j] && SelectToComment(lines[j]) is var (t, r) && EncodedTokens([.. t.Values, .. r]) is [_, ..])
                    break;
                // Brief T63 (#419): a line holding a stored value (any variant, any position) is never removed: in block
                // content it stays as it is (and ends the run); otherwise it is commented out and the run goes on, so
                // later filler lines of the same plain scalar still go and the file still parses.
                if (TokensIn(lines[j]) is [_, ..] held)
                {
                    keptContinuations.Add(j);
                    if (blockContent[j])
                    {
                        skipped.AddRange(held.Select(token => new SkippedValue(j + 1, j + 1, token, SkippedReason.InBlockScalar)));
                        break;
                    }
                    var at = Indentation.LeadingWhitespace(lines[j]);
                    var commented = lines[j][..at] + "# " + lines[j][at..];
                    diffs.Add(new CommentedLineDiff(j + 1, lines[j], commented));
                    lines[j] = commented;
                    skipped.AddRange(held.Select(token => new SkippedValue(j + 1, j + 1, token, SkippedReason.ContinuationLine)));
                    continue;
                }
                linesToRemove.Add(j);
                diffs.Add(new LineDiff(j + 1, lines[j], ""));
            }
        }
        // A left multi-line occurrence is reported unless a replacement overlaps it.
        List<MultiLineOccurrence> reportedLeft = [];
        foreach (var (occurrence, reason) in left)
        {
            if (!replacedRanges.Exists(r => r.Start < occurrence.End && occurrence.Start < r.End))
            {
                skipped.Add(new SkippedValue(occurrence.First + 1, occurrence.Last + 1, occurrence.Token, reason));
                reportedLeft.Add(occurrence);
            }
        }
        // Brief T60, R26 (GLM r14 Minor 13, GLM r15 M-1): a multi-line occurrence of a value a merge set aside, decided
        // once the replacements and the left reports are complete: silent only when a replacement covers it whole,
        // another token's reported left occurrence has its span, or it is the content of its own token's T20 block.
        List<MultiLineOccurrence> reportedDiscarded = [];
        foreach (var occurrence in discardedMultiLine)
        {
            if (replacedRanges.Exists(r => r.Start <= occurrence.Start && occurrence.End <= r.End)
                || reportedLeft.Exists(l => l.Token != occurrence.Token && l.Start == occurrence.Start && l.End == occurrence.End)
                || setAsideBlocks.Exists(b => b.Token == occurrence.Token && b.Start <= occurrence.Start && occurrence.End <= b.End))
                continue;
            skipped.Add(new SkippedValue(occurrence.First + 1, occurrence.Last + 1, occurrence.Token, SkippedReason.SetAside));
            reportedDiscarded.Add(occurrence);
        }
        // Controller ruling (T60 Task 4 r3), superseding the brief's accepted same-token double (R26 "Once", MiMo r14 I-1 b):
        // a line hit wholly inside a reported multi-line occurrence of its own token is that occurrence's (its report
        // covers the hit's line); every other one is reported. Partial overlap of two values stays two reports.
        foreach (var (report, start, end) in lineSetAside)
        {
            if (!reportedDiscarded.Exists(d => d.Token == report.Token && d.Start <= start && end <= d.End))
                skipped.Add(report);
        }
        foreach (var (report, start, end) in lineSetAside)
            lineSpans.Skipped[report] = (start, end);
        // The reported multi-line occurrences and set-aside blocks, with their spans: another token's covers a net hit
        // only with the same span (its value is the same text).
        List<(int Start, int End, string Token)> reportedSpans =
        [
            .. reportedLeft.Select(static o => (o.Start, o.End, o.Token)),
            .. reportedDiscarded.Select(static o => (o.Start, o.End, o.Token)),
            .. setAsideBlocks.Select(static b => (b.Start, b.End, b.Token)),
        ];
        var net = SafetyNet(content, lineStarts, blockContent, replacedRanges, skipped, unreplaced, lineSpans, reportedSpans);
        // A line merged into a multi-line replacement isn't removed: its text after the value and marker stays.
        ReportEscaped(content, lineStarts, [.. linesToRemove.Except(mergedLines)], replacedRanges, skipped, unreplaced);
        if (LineEndingViews.HasLoneCr(content))
        {
            // #452: the paths above end a line at \n only. The net's reports name the lines check, apply and an editor count.
            var starts = PlaintextScan.LineStarts(content);
            skipped.RemoveAll(static s => s.Reason == SkippedReason.UnconvertedValue);
            skipped.AddRange(net.Select(hit =>
                new SkippedValue(LineIndex(starts, hit.Start) + 1, LineIndex(starts, hit.End - 1) + 1, hit.Token, SkippedReason.UnconvertedValue)));
        }
        List<SkippedValue> ordered = [.. skipped.OrderBy(static s => s.FirstLine).ThenBy(static s => s.LastLine)
            .ThenBy(static s => s.Token, StringComparer.Ordinal)];
        return new ToCommentReport(string.Join('\n', lines.Where((_, i) => !linesToRemove.Contains(i))), diffs, unreplaced,
            ordered, [.. replacedNames]);
    }

    /// <summary>
    /// Brief T63 (#419): the distinct tokens (<c>name</c> or <c>name:previous</c>) of every hit on <paramref name="line"/>:
    /// every variant kind, burned ones too, no token-boundary or whole-value rule. One line holds no line break, so its raw
    /// scan is all its views.
    /// </summary>
    private List<string> TokensIn(string line) =>
        [.. index.Scan(line).Select(static hit => hit.IsPrevious ? hit.Name + SecretsDb.PreviousSuffix : hit.Name).Distinct(StringComparer.Ordinal)];

    /// <summary>
    /// Brief T50b: the rejected spans to report: not overlapped by a taken one, and one per occurrence (a rejected span
    /// overlapping one of its own token already reported is the same occurrence in another form, a value's base64url
    /// inside its padded base64).
    /// </summary>
    private static List<Span> Reportable(List<Span> rejected, SortedList<int, Span> taken)
    {
        List<Span> reported = [];
        foreach (var span in rejected)
        {
            if (Overlaps(taken, span.Start, span.End)
                || reported.Exists(r => r.Token == span.Token && r.Start < span.End && span.Start < r.End))
                continue;
            reported.Add(span);
        }
        return reported;
    }

    /// <summary>
    /// Brief T50b Task 3: every occurrence the line path finds in <paramref name="kept"/> (text a multi-line replacement
    /// keeps on line <paramref name="line"/>), reported. Brief T60, R26 (MiMo r14 M-2): a value a merge set aside there
    /// is reported <see cref="SkippedReason.SetAside"/> unless one of those reports has its span (nothing in kept text is
    /// replaced).
    /// </summary>
    private void ReportKept(string kept, int line, int offset, List<SkippedValue> skipped, LineSpans lineSpans,
        Action<int, string, int, int> setAside)
    {
        var (taken, rejected) = SelectToComment(kept);
        var reported = Reportable([.. taken.Values, .. rejected], []);
        foreach (var span in reported)
        {
            var report = new SkippedValue(line + 1, line + 1, span.Token, SkippedReason.NotWholeValue);
            skipped.Add(report);
            lineSpans.Skipped[report] = (offset + span.Start, offset + span.End);
        }
        foreach (var occurrence in DiscardedOccurrences(kept))
        {
            if (!reported.Exists(s => SameSpan(s, occurrence)))
                setAside(line, occurrence.Token, offset + occurrence.RawStart, offset + occurrence.RawEnd);
        }
    }

    /// <summary>
    /// Brief T60 (#312), R26: an occurrence of a value a merge set aside: its token, its span as
    /// <see cref="SelectToComment"/> would give it if its entry were the only one (<see cref="Start"/>..<see cref="End"/>),
    /// and its raw hit (<see cref="RawStart"/>..<see cref="RawEnd"/>).
    /// </summary>
    private readonly record struct SetAsideOccurrence(int Start, int End, int RawStart, int RawEnd, string Token, string Text);

    private static bool SameSpan(Span span, SetAsideOccurrence occurrence) =>
        span.Token != occurrence.Token && span.Start == occurrence.Start && span.End == occurrence.End;

    /// <summary>
    /// Brief T60 (#312), R26: the occurrences of values a merge set aside in <paramref name="text"/> (one line, or the
    /// text a replacement keeps on one): every hit of a <c>:discarded</c> token, whether or not
    /// <see cref="ToCommentProcessor.FillsBack"/> holds, except a short value's hit that isn't delimited (T30). Grouped
    /// before anything else: one span held by entries of several secrets is one occurrence, of the ordinally first token;
    /// a hit of one token inside another of that token is one occurrence (another form of it, base64url inside base64, or
    /// a value of a secret inside another of its values), and so are two overlapping hits of one token and one text (a
    /// value that overlaps itself, code review t4r3); then two occurrences whose spans with their quotes are equal are
    /// one, of the ordinally first token. Two hits of one token and different texts that only overlap are two:
    /// <c>name:discarded</c> names every entry of a secret, so they may be two values (code review t4r2). Each fold looks
    /// at raw spans in raw order, so no order of the extended spans lets a contained hit escape (code review t4r3, MiMo
    /// Minor 2).
    /// </summary>
    private List<SetAsideOccurrence> DiscardedOccurrences(string text)
    {
        List<SetAsideOccurrence> found = [];
        foreach (var (hit, matched, rawStart, rawEnd, _) in RawHits(text))
        {
            if (!IsDiscardedHit(hit) || (index.IsShortValue(hit) && !TokenBoundary.IsDelimited(text, rawStart, rawEnd - rawStart)))
                continue;
            var (start, end) = (rawStart, rawEnd);
            var patterns = ToCommentProcessor.AnchoredPatterns(matched);
            foreach (var (at, alternative) in new[] { (rawStart - 1, 0), (rawStart - 1, 1), (rawStart, 2) })
            {
                if (at < 0 || patterns[alternative].Match(text, at) is not { Success: true } match)
                    continue;
                (start, end) = (at, at + match.Length);
                break;
            }
            found.Add(new SetAsideOccurrence(start, end, rawStart, rawEnd, hit.Name, matched));
        }
        // A hit of one raw span under several tokens is their one value (in that form): the ordinally first token keeps it,
        // before the forms of one token are folded (one inside another), so x's and z's base64url inside their base64 stay
        // one occurrence.
        var bySpan = found.GroupBy(static o => (o.RawStart, o.RawEnd))
            .Select(static g => g.OrderBy(static o => o.Token, StringComparer.Ordinal).First());
        // Code review t4r5 (MiMo Minor 2): the self-overlap fold is transitive: a hit folds into the occurrence one of whose
        // folded hits (not the widened union) it overlaps with the same text; the occurrence's raw span grows to cover it.
        List<SetAsideOccurrence> forms = [];
        List<(int Form, SetAsideOccurrence Hit)> members = [];
        foreach (var occurrence in bySpan.OrderBy(static o => o.RawStart).ThenByDescending(static o => o.RawEnd - o.RawStart)
                     .ThenBy(static o => o.Token, StringComparer.Ordinal))
        {
            if (forms.Exists(g => g.Token == occurrence.Token && g.RawStart <= occurrence.RawStart && occurrence.RawEnd <= g.RawEnd))
                continue;
            var self = members.FindIndex(m => m.Hit.Token == occurrence.Token && m.Hit.Text == occurrence.Text
                                              && m.Hit.RawStart < occurrence.RawEnd && occurrence.RawStart < m.Hit.RawEnd);
            if (self >= 0)
            {
                var form = members[self].Form;
                forms[form] = forms[form] with { RawEnd = Math.Max(forms[form].RawEnd, occurrence.RawEnd) };
                members.Add((form, occurrence));
                continue;
            }
            members.Add((forms.Count, occurrence));
            forms.Add(occurrence);
        }
        List<SetAsideOccurrence> grouped = [];
        foreach (var occurrence in forms.OrderBy(static o => o.Token, StringComparer.Ordinal))
        {
            if (!grouped.Exists(g => g.Start == occurrence.Start && g.End == occurrence.End))
                grouped.Add(occurrence);
        }
        return [.. grouped.OrderBy(static o => o.RawStart)];
    }

    /// <summary>
    /// Brief T60 (#312), R26, the line path (and the block-content branch): each occurrence of a value a merge set aside
    /// on line <paramref name="i"/> is reported <see cref="SkippedReason.SetAside"/>, unless (a) a span another token
    /// replaces covers it whole, or (b) another token's span of the same start and length is reported on this line, or it
    /// lies in its own token's T20 block, reported already. On a block-kept line nothing is replaced, so only (b) applies:
    /// an encoded span (its token's <see cref="UnreplacedLine"/>) or a plain one reported <see cref="SkippedReason.InBlockScalar"/>.
    /// <see cref="InsideLeft"/> is not applied to the occurrence itself.
    /// </summary>
    private void ReportSetAside(string line, int i, int offset, SortedList<int, Span> taken, List<Span> rejected, bool blockContent,
        Func<int, int, bool> insideLeft, Func<int, string, bool> inOwnBlock, Action<int, string, int, int> setAside)
    {
        var occurrences = DiscardedOccurrences(line);
        if (occurrences.Count == 0)
            return;
        var blockKept = blockContent && EncodedTokens([.. taken.Values, .. rejected]).Count > 0;
        List<Span> reported = blockKept
            ? [.. taken.Values.Concat(rejected).Where(s =>
                s.Kind.BaseKind() != VariantKind.Plain || !insideLeft(offset + s.Start, offset + s.End))]
            : [.. Reportable(rejected, taken).Where(s => !insideLeft(offset + s.Start, offset + s.End))];
        foreach (var occurrence in occurrences)
        {
            if (inOwnBlock(i, occurrence.Token)
                || (!blockKept && taken.Values.Any(s => s.Token != occurrence.Token && s.Start <= occurrence.Start && occurrence.End <= s.End))
                || reported.Exists(s => SameSpan(s, occurrence)))
                continue;
            setAside(i, occurrence.Token, offset + occurrence.RawStart, offset + occurrence.RawEnd);
        }
    }

    /// <summary>
    /// Brief T60 (#312), R26 (GLM r16 M-2): lines <paramref name="first"/>..<paramref name="last"/> are about to be
    /// replaced from <paramref name="removedStart"/> to <paramref name="removedEnd"/> (raw positions). An occurrence of a
    /// value a merge set aside on them whose raw span overlaps that text without lying inside it whole would leave part
    /// of the value in the file: reported on the line it starts on. One inside it is removed with it; one wholly outside
    /// it is in the kept text (<see cref="ReportKept"/>).
    /// </summary>
    private void ReportCrossing(string[] lines, List<int> lineStarts, int first, int last, int removedStart, int removedEnd,
        Action<int, string, int, int> setAside)
    {
        for (var j = first; j <= last; j++)
        {
            foreach (var occurrence in DiscardedOccurrences(lines[j]))
            {
                var (start, end) = (lineStarts[j] + occurrence.RawStart, lineStarts[j] + occurrence.RawEnd);
                if (start < removedEnd && removedStart < end && !(removedStart <= start && end <= removedEnd))
                    setAside(j, occurrence.Token, start, end);
            }
        }
    }

    /// <summary>
    /// Brief T50b Task 3 (#399): a value found across a line break, with its quotes and a consumed marker:
    /// raw span <see cref="Start"/>..<see cref="End"/> (the value with its quotes, without the marker),
    /// <see cref="MarkerEnd"/> (the end of a consumed marker, or <see cref="End"/>), and its first and last line
    /// (0-based; a line break belongs to the line it ends). <see cref="AtLineBreak"/>: the value starts or ends with a
    /// line break, so it is never replaced.
    /// </summary>
    private sealed record MultiLineOccurrence(int Start, int End, int MarkerEnd, int First, int Last, string Token, bool AtLineBreak);

    private static readonly Regex ConsumedMarker = new(@"\G\s*#\s*tswap\s*:\s*[a-zA-Z0-9_-]+(?::previous|:totp|:discarded)?(?![-\w])");

    /// <summary>
    /// Brief T50b Task 3 (#399): the occurrences in the raw <paramref name="content"/> (and its line-ending views)
    /// whose raw span holds a <c>\n</c>, selected as <see cref="Select"/> does: priority order, no overlap, short values
    /// only where delimited. Brief T60 (#312), R26: with <paramref name="discarded"/>, the occurrences of values a merge
    /// set aside instead: none dropped for an overlap; one raw span under several tokens, and one token's hit inside
    /// another of its hits (another form, or another value of the same secret), are one occurrence, and so are its
    /// overlapping hits of one matched text (a value overlapping itself, folded transitively into their union) and two
    /// whose spans with their quotes are equal. Without it,
    /// every other value.
    /// </summary>
    private List<MultiLineOccurrence> SelectMultiLine(string content, List<int> lineStarts, bool discarded)
    {
        if (!content.Contains('\n'))
            return [];
        // Brief T60 (#312), R26: the values a merge set aside are selected apart (they never take a span from another token).
        List<ViewHit> hits = [.. ViewHits(content, anyLineBreak: false).Where(h => IsDiscardedHit(h.Hit) == discarded
            && content.AsSpan(h.RawStart, h.RawEnd - h.RawStart).Contains('\n'))];
        if (hits.Count == 0)
            return [];
        List<Span> selected;
        if (discarded)
        {
            // Code review t4r1 (MiMo Finding 1), R26 "Once": no selection among the values a merge set aside, so an
            // occurrence that overlaps another without equalling it is never dropped. As on the line path: one raw span
            // under several tokens is grouped first, to the ordinally first token (R26 "before anything else"; code
            // review t4r3, MiMo Minor 3: z holding a value x holds inside another of its values); then a hit of one token
            // inside another of its hits is one occurrence (code review t4r2: only inside, since one token names every
            // entry of a secret and two of them may overlap); equal spans with their quotes are folded below.
            var bySpan = Entries(content, hits, wholeTokenShortValues: true)
                .SelectMany(static e => e.Spans.Select(sp => (Span: new Span(sp.Start, sp.End, "", e.Entry.Token, e.Entry.Kind), e.Entry.Text)))
                .GroupBy(static h => (h.Span.Start, h.Span.End))
                .Select(static g => g.OrderBy(static h => h.Span.Token, StringComparer.Ordinal).First());
            selected = [];
            List<(int Selected, Span Hit, string Text)> members = [];
            foreach (var (span, text) in bySpan.OrderBy(static h => h.Span.Start).ThenByDescending(static h => h.Span.End - h.Span.Start)
                         .ThenBy(static h => h.Span.Token, StringComparer.Ordinal))
            {
                if (selected.Exists(k => k.Token == span.Token && k.Start <= span.Start && span.End <= k.End))
                    continue;
                // Code review t4r4 (GLM Minor 2), t4r5 (MiMo Minor 2), as on the line path: a value that overlaps itself is
                // one occurrence, transitively (a hit overlapping one of its folded hits, with the same matched text, so
                // the \n and \r\n spellings compare alike); on several lines it becomes their union, so its report covers
                // every line any part is on.
                var self = members.FindIndex(m => m.Hit.Token == span.Token && m.Text == text && m.Hit.Start < span.End && span.Start < m.Hit.End);
                if (self >= 0)
                {
                    var at = members[self].Selected;
                    selected[at] = selected[at] with { End = Math.Max(selected[at].End, span.End) };
                    members.Add((at, span, text));
                    continue;
                }
                members.Add((selected.Count, span, text));
                selected.Add(span);
            }
        }
        else
        {
            SortedList<int, Span> taken = [];
            foreach (var (entry, spans) in Entries(content, hits, wholeTokenShortValues: true))
            {
                var position = 0;
                foreach (var (s, e) in spans)
                {
                    if (s < position || Overlaps(taken, s, e))
                        continue;
                    taken.Add(s, new Span(s, e, "", entry.Token, entry.Kind));
                    position = e;
                }
            }
            selected = [.. taken.Values];
        }
        List<MultiLineOccurrence> found = [];
        foreach (var span in selected)
        {
            var (start, end) = (span.Start, span.End);
            // Code review (MiMo I-1): a final CR that is the CR of a CRLF, or the file's last character, ends at a line
            // break too: replacing it would consume the line break (or index past the normalised line).
            var atLineBreak = content[start] == '\n' || (content[start] == '\r' && start + 1 < content.Length && content[start + 1] == '\n')
                || content[end - 1] == '\n' || (content[end - 1] == '\r' && (end == content.Length || content[end] == '\n'));
            if (start > 0 && content[start - 1] is '"' or '\'' && end < content.Length && content[end] == content[start - 1])
                (start, end) = (start - 1, end + 1);
            var lineEnd = content.IndexOf('\n', end) is var lf and >= 0 ? lf : content.Length;
            var markerEnd = end;
            if (!atLineBreak && ConsumedMarker.Match(content[..lineEnd], end) is { Success: true } marker)
                markerEnd = end + marker.Length;
            found.Add(new MultiLineOccurrence(start, end, markerEnd, LineIndex(lineStarts, start), LineIndex(lineStarts, end - 1), span.Token, atLineBreak));
        }
        // Brief T60, R26 "Once" (code review t4r2, MiMo F4): as on the line path, two occurrences of values a merge set aside
        // whose spans (with their quotes) are equal are one, of the ordinally first token.
        return discarded
            ? [.. found.GroupBy(static o => (o.Start, o.End)).Select(static g => g.MinBy(static o => o.Token, StringComparer.Ordinal)!)]
            : found;
    }

    /// <summary>Brief T50b: R2 when any line of <paramref name="occurrence"/> is block-scalar content, else R1.</summary>
    private static SkippedReason BlockReason(MultiLineOccurrence occurrence, bool[] blockContent) =>
        Enumerable.Range(occurrence.First, occurrence.Last - occurrence.First + 1).Any(j => blockContent[j])
            ? SkippedReason.InBlockScalar
            : SkippedReason.NotWholeValue;

    /// <summary>
    /// Brief T50b Task 3: the one line that replaces lines a..b of <paramref name="occurrence"/>
    /// (<c>{before}""  # tswap: {token}{after}</c>), or null when it is left: it starts or ends with a line break, the
    /// whole-value rule fails (a line break is a control character, so only <c>:</c> qualifies), or a line of it is
    /// block-scalar content.
    /// </summary>
    private static string? MultiLineReplacement(MultiLineOccurrence occurrence, string[] lines, List<int> lineStarts, bool[] blockContent)
    {
        if (occurrence.AtLineBreak || BlockReason(occurrence, blockContent) == SkippedReason.InBlockScalar)
            return null;
        var before = lines[occurrence.First][..(occurrence.Start - lineStarts[occurrence.First])];
        var last = lines[occurrence.Last];
        var valueEnd = occurrence.End - lineStarts[occurrence.Last];
        var markerEnd = occurrence.MarkerEnd - lineStarts[occurrence.Last];
        var after = last[markerEnd..];
        if (!ToCommentProcessor.FillsBack(before, last[valueEnd..markerEnd], after, envForm: false))
            return null;
        return before + ToCommentProcessor.Replacement(occurrence.Token) + after;
    }

    /// <summary>
    /// Controller ruling (T60 Task 4 r7, fail closed): after every other path, the file is scanned with its whitespace
    /// (CR, LF, space, tab) removed, so a multi-line value's whitespace-stripped form is found whatever the indentation,
    /// line structure, header, chomping or folding of the block holding it; a short value only where it is delimited in the
    /// raw text (T30, code review t4r8). A hit over several lines (or, #452, holding a lone <c>\r</c>: this
    /// class ends a line at <c>\n</c> only, so it can't put a marker at the end of such a line) that no replacement removed whole is reported
    /// <see cref="SkippedReason.UnconvertedValue"/>, never converted, unless it is covered: by a report of its own token
    /// over all its lines, or by another token's reported occurrence with the same span (one text two tokens hold). The
    /// hits fold as R26 "Once": one span under several tokens is the ordinally first's (a non-<c>:discarded</c> token
    /// before any <c>:discarded</c> one, whole-feature review r1), a hit of a token inside another
    /// of its hits is that one, and one text overlapping itself is one occurrence over the union; two different values of
    /// one secret that only overlap are two. Every one-line report of a token (SetAside, NotWholeValue, InBlockScalar,
    /// UnreplacedLine) whose raw span lies inside that token's net occurrence folds into its report (the r3 rule). Today
    /// only SetAside can lie there (a second value of one secret, inside the first's text: a net occurrence's span holds
    /// only its own characters and whitespace); the other three are recorded and folded defensively (code review t4r9,
    /// GLM 2), and T63's continuation-line reports carry no span and never fold. A
    /// block warning with no token (<see cref="SkippedReason.UnreadBlockHeader"/>, <see cref="SkippedReason.AmbiguousBlock"/>)
    /// whose content holds a net report is dropped: the occurrence's report is the one report for it. The scan is one more
    /// pass over the file like <see cref="SelectMultiLine"/>'s (the index's rolling hash per stored length).
    /// </summary>
    private List<NetHit> SafetyNet(string content, List<int> lineStarts, bool[] blockContent, List<(int Start, int End)> replacedRanges,
        List<SkippedValue> skipped, List<UnreplacedLine> unreplaced, LineSpans lineSpans,
        List<(int Start, int End, string Token)> reportedSpans)
    {
        if (!content.Contains('\n') && !LineEndingViews.HasLoneCr(content))
            return [];
        var view = new StringBuilder(content.Length);
        List<int> raw = new(content.Length);
        for (var i = 0; i < content.Length; i++)
        {
            if (IsStripped(content[i]))
                continue;
            view.Append(content[i]);
            raw.Add(i);
        }
        var viewText = view.ToString();
        // An occurrence's span without its edge whitespace, with its quotes or without them, comparable with a net hit's
        // (a value may hold the quotes itself).
        bool SameSpan(int start, int end, int hitStart, int hitEnd)
        {
            (int, int) Trim(int s, int e)
            {
                while (s < e && IsStripped(content[s])) s++;
                while (e > s && IsStripped(content[e - 1])) e--;
                return (s, e);
            }
            if (Trim(start, end) == (hitStart, hitEnd))
                return true;
            return end - start >= 2 && content[start] is '"' or '\'' && content[end - 1] == content[start]
                && Trim(start + 1, end - 1) == (hitStart, hitEnd);
        }
        List<NetHit> found = [];
        foreach (var hit in index.Scan(viewText))
        {
            if (hit.Kind.BaseKind() != VariantKind.WhitespaceStripped)
                continue;
            var (start, end) = (raw[hit.Start], raw[hit.Start + hit.Length - 1] + 1);
            if (index.IsShortValue(hit) && !TokenBoundary.IsDelimited(content, start, end - start))
                continue;
            var (first, last) = (LineIndex(lineStarts, start), LineIndex(lineStarts, end - 1));
            // #452: a lone \r is a line break too, but the line numbers here count \n only.
            if (first == last && !content.AsSpan(start, end - start).Contains('\r'))
                continue;
            var token = hit.IsPrevious ? hit.Name + SecretsDb.PreviousSuffix : hit.Name;
            var gone = Enumerable.Range(hit.Start, hit.Length).All(v => replacedRanges.Exists(r => r.Start <= raw[v] && raw[v] < r.End));
            if (!gone)
                found.Add(new(start, end, first, last, token, viewText.Substring(hit.Start, hit.Length)));
        }
        // One span under several tokens is the ordinally first's (R26 "Once": grouped before anything else); then it is
        // covered or not, as that token's.
        bool Covered(NetHit hit) =>
            skipped.Exists(r => r.Token == hit.Token && r.FirstLine <= hit.First + 1 && hit.Last + 1 <= r.LastLine)
            || reportedSpans.Exists(o => o.Token != hit.Token && SameSpan(o.Start, o.End, hit.Start, hit.End));
        List<NetHit> kept = [];
        // Whole-feature review r1 (GLM Minor): a non-:discarded token first, as run, redact and the other paths label it.
        foreach (var hit in found.GroupBy(static f => (f.Start, f.End))
                     .Select(static g => g.OrderBy(static f => IsDiscarded(f.Token)).ThenBy(static f => f.Token, StringComparer.Ordinal).First())
                     .Where(h => !Covered(h)).OrderBy(static f => f.Start).ThenByDescending(static f => f.End))
        {
            if (kept.Exists(k => k.Token == hit.Token && k.Start <= hit.Start && hit.End <= k.End))
                continue;
            var self = kept.FindIndex(k => k.Token == hit.Token && k.Text == hit.Text && k.Start < hit.End && hit.Start < k.End);
            if (self >= 0)
                kept[self] = kept[self] with { End = Math.Max(kept[self].End, hit.End), Last = Math.Max(kept[self].Last, hit.Last) };
            else
                kept.Add(hit);
        }
        foreach (var hit in kept)
            skipped.Add(new SkippedValue(hit.First + 1, hit.Last + 1, hit.Token, SkippedReason.UnconvertedValue));
        bool InsideNet((int Start, int End) span, string token) =>
            kept.Exists(k => k.Token == token && k.Start <= span.Start && span.End <= k.End);
        // Net reports have no recorded span, so this takes in only the other paths' one-line reports.
        skipped.RemoveAll(r => lineSpans.Skipped.TryGetValue(r, out var span) && InsideNet(span, r.Token));
        unreplaced.RemoveAll(u => lineSpans.Unreplaced.TryGetValue(u, out var span) && InsideNet(span, u.Token));
        skipped.RemoveAll(r => r.Token.Length == 0 && r.Reason is SkippedReason.UnreadBlockHeader or SkippedReason.AmbiguousBlock
            && kept.Exists(k => r.FirstLine <= k.First && k.Last <= BlockLast(r.FirstLine - 1)));
        int BlockLast(int header)
        {
            var j = header + 1;
            while (j < blockContent.Length && blockContent[j])
                j++;
            return j - 1;
        }
        return kept;
    }

    /// <summary>
    /// #538: the values spelled with JSON or YAML escapes (<see cref="AddDecodedHits"/>), which no other path looks for:
    /// reported, never replaced. Whether such text is that value depends on how the file is read (<c>\u0041</c> is an A in
    /// a double-quoted scalar and six characters in any other). Not reported: one whose text was replaced or removed, and
    /// one of a token with a report on all its lines; nor one inside a longer word, as where it is written plainly. Of
    /// overlapping ones the leftmost, then the longest, then the token <c>redact</c> prefers (<see cref="Compare"/>).
    /// </summary>
    private void ReportEscaped(string content, List<int> lineStarts, HashSet<int> removed, List<(int Start, int End)> replacedRanges,
        List<SkippedValue> skipped, List<UnreplacedLine> unreplaced)
    {
        List<ViewHit> hits = [];
        AddDecodedHits(content, hits);
        var next = 0;
        foreach (var (hit, matched, start, end, neighbours) in hits.OrderBy(static h => h.RawStart).ThenByDescending(static h => h.RawEnd)
                     .ThenBy(static h => IsDiscardedHit(h.Hit)).ThenBy(h => !h.Hit.IsPrevious && burned.Contains(h.Hit.Name))
                     .ThenBy(static h => Token(h.Hit), StringComparer.Ordinal))
        {
            if (start < next || neighbours is not { } n || !TokenBoundary.IsDelimited(n.Text, n.Start, n.Length))
                continue;
            // Written as it is: the other paths see it, except where only an escape beside it sets it apart (in "x\nab12"
            // they read the n as part of the word). A line break written in another way is no escape.
            var raw = content[start..end];
            if ((!raw.Contains('\\') || raw.ReplaceLineEndings("\n") == matched.ReplaceLineEndings("\n"))
                && TokenBoundary.IsDelimited(content, start, end - start))
                continue;
            next = end;
            var (first, last) = (LineIndex(lineStarts, start), LineIndex(lineStarts, end - 1));
            var token = Token(hit);
            if (replacedRanges.Exists(r => r.Start <= start && end <= r.End)
                || Enumerable.Range(first, last - first + 1).All(removed.Contains)
                || skipped.Exists(r => r.Token == token && r.FirstLine <= first + 1 && last + 1 <= r.LastLine)
                || unreplaced.Exists(u => u.Token == token && first == last && u.LineNumber == first + 1))
                continue;
            skipped.Add(new SkippedValue(first + 1, last + 1, token, IsDiscardedHit(hit) ? SkippedReason.SetAside : SkippedReason.Escaped));
        }

        static string Token(FingerprintHit hit) => hit.IsPrevious ? hit.Name + SecretsDb.PreviousSuffix : hit.Name;
    }

    /// <summary>The 0-based line holding offset <paramref name="at"/>, given each line's start offset in order.</summary>
    private static int LineIndex(List<int> lineStarts, int at)
    {
        var index = lineStarts.BinarySearch(at);
        return index >= 0 ? index : ~index - 1;
    }

    /// <summary>The whitespace the stripped variant removes (<see cref="SecretVariants"/>): CR, LF, space, tab.</summary>
    private static bool IsStripped(char c) => SecretVariants.IsStrippedWhitespace(c);

    /// <summary>
    /// The raw spans of one-line reports, keyed by reference (two equal records are two reports), for the safety net's fold.
    /// </summary>
    private sealed class LineSpans
    {
        public Dictionary<SkippedValue, (int Start, int End)> Skipped { get; } = new(ReferenceEqualityComparer.Instance);
        public Dictionary<UnreplacedLine, (int Start, int End)> Unreplaced { get; } = new(ReferenceEqualityComparer.Instance);
    }

    /// <summary>A safety-net hit: raw span, 0-based lines, token and the stripped text it matched.</summary>
    private sealed record NetHit(int Start, int End, int First, int Last, string Token, string Text);

    /// <summary>Brief T60 (#312): whether <paramref name="token"/> names a value a merge set aside (<c>name:discarded</c>).</summary>
    private static bool IsDiscarded(string token) => token.EndsWith(SecretsDb.DiscardedSuffix, StringComparison.Ordinal);

    /// <summary>Brief T60 (#312): a hit of a value a merge set aside (indexed as <c>name:discarded</c>, never as a previous value).</summary>
    private static bool IsDiscardedHit(FingerprintHit hit) => !hit.IsPrevious && IsDiscarded(hit.Name);

    /// <summary>Brief T50b: the secret's name in <paramref name="token"/>, without <c>:previous</c> or <c>:discarded</c> (brief T60).</summary>
    private static string BaseName(string token) =>
        token.EndsWith(SecretsDb.PreviousSuffix, StringComparison.Ordinal) ? token[..^SecretsDb.PreviousSuffix.Length]
        : IsDiscarded(token) ? token[..^SecretsDb.DiscardedSuffix.Length]
        : token;

    /// <summary>
    /// Brief T22: the distinct tokens of the encoded (not plain) spans in <paramref name="spans"/>, ordinally. Brief T54:
    /// by base kind, so the NFC and NFD plain spellings are plain and their stripped and encoded kinds encoded.
    /// </summary>
    private static List<string> EncodedTokens(IEnumerable<Span> spans) =>
        [.. spans.Where(static s => s.Kind.BaseKind() != VariantKind.Plain).Select(static s => s.Token).Distinct().Order(StringComparer.Ordinal)];

    /// <summary>
    /// Brief T20 (#315): the token (<c>name</c> or <c>name:previous</c>) of the stored value whose
    /// <b>plain</b> variant is the whole of <paramref name="candidate"/>, or the whole of it minus its
    /// single trailing LF (a value ingested without one); null when none is. Any retained version
    /// counts, burned ones too; never a base64, base64url or whitespace-stripped variant. The longest
    /// match wins, then a live value over a burned one, then the token ordinally. Brief T54 (owner decision 2):
    /// the value's NFC or NFD spelling counts as plain too; <c>apply</c> then fills in the stored spelling.
    /// </summary>
    private string? WholeValueToken(string candidate) =>
        WholeValueToken(candidate, discarded: false) ?? WholeValueToken(candidate, discarded: true);

    /// <summary>
    /// Brief T60 (#312), R22: <see cref="WholeValueToken(string)"/> among the values a merge set aside only
    /// (<paramref name="discarded"/>), or among every other value: the best non-<c>:discarded</c> token wins whenever one
    /// matches the whole block; only then the first <c>:discarded</c> one, by the same tie-breaks.
    /// </summary>
    private string? WholeValueToken(string candidate, bool discarded)
    {
        var shorter = candidate.EndsWith('\n') ? candidate.Length - 1 : -1;
        (int Length, bool Burned, string Token)? best = null;
        foreach (var hit in index.Scan(candidate))
        {
            if (IsDiscardedHit(hit) != discarded
                || hit.Kind.BaseKind() != VariantKind.Plain || hit.Start != 0 || (hit.Length != candidate.Length && hit.Length != shorter))
                continue;
            var found = (hit.Length, Burned: !hit.IsPrevious && burned.Contains(hit.Name),
                Token: hit.IsPrevious ? hit.Name + SecretsDb.PreviousSuffix : hit.Name);
            if (best is not { } b
                || found.Length > b.Length
                || (found.Length == b.Length && (found.Burned, b.Burned) is (false, true))
                || (found.Length == b.Length && found.Burned == b.Burned && string.CompareOrdinal(found.Token, b.Token) < 0))
                best = found;
        }
        return best?.Token;
    }

    /// <summary>
    /// The <paramref name="hits"/> of <paramref name="text"/> grouped into entries, in priority order, each with
    /// its raw spans left to right (one per raw start: the first found). An entry's length and text are its
    /// hit's own (brief T50a: in its view). With <paramref name="wholeTokenShortValues"/> (brief T30,
    /// <c>redact</c>) a hit of a short value version whose raw span isn't delimited in <paramref name="text"/>
    /// is left out before grouping, so it never takes a span from another value.
    /// </summary>
    private List<(Entry Entry, List<(int Start, int End)> Spans)> Entries(string text, List<ViewHit> hits, bool wholeTokenShortValues)
    {
        Dictionary<Entry, List<(int Start, int End)>> byEntry = [];
        foreach (var (hit, matched, rawStart, rawEnd, neighbours) in hits)
        {
            if (wholeTokenShortValues && index.IsShortValue(hit)
                && !(neighbours is { } n ? TokenBoundary.IsDelimited(n.Text, n.Start, n.Length) : TokenBoundary.IsDelimited(text, rawStart, rawEnd - rawStart)))
                continue;
            var token = hit.IsPrevious ? hit.Name + SecretsDb.PreviousSuffix : hit.Name;
            var entry = new Entry(hit.Length, matched, !hit.IsPrevious && burned.Contains(hit.Name),
                token, SecretProcessor.TypeOf(hit.Kind), hit.Kind);
            if (!byEntry.TryGetValue(entry, out var spans))
                byEntry[entry] = spans = [];
            spans.Add((rawStart, rawEnd));
        }
        List<(Entry Entry, List<(int Start, int End)> Spans)> entries = [];
        foreach (var (entry, spans) in byEntry)
        {
            // Stable: of two spans at one raw start, the first found stays.
            List<(int Start, int End)> ordered = [];
            foreach (var span in spans.OrderBy(static s => s.Start))
            {
                if (ordered.Count == 0 || ordered[^1].Start != span.Start)
                    ordered.Add(span);
            }
            entries.Add((entry, ordered));
        }
        entries.Sort(static (x, y) => Compare(x.Entry, y.Entry));
        return entries;
    }

    private static int Compare(Entry a, Entry b)
    {
        var cmp = b.Length.CompareTo(a.Length);
        if (cmp != 0) return cmp;
        cmp = string.CompareOrdinal(a.Text, b.Text);
        if (cmp != 0) return cmp;
        // Brief T60 (#312), Task 4 (GLM r13 M-B): a value a merge set aside never wins a shared value, even from a burned name.
        cmp = IsDiscarded(a.Token).CompareTo(IsDiscarded(b.Token));
        if (cmp != 0) return cmp;
        cmp = a.Burned.CompareTo(b.Burned);
        if (cmp != 0) return cmp;
        cmp = string.CompareOrdinal(a.Token, b.Token);
        if (cmp != 0) return cmp;
        cmp = a.Type.CompareTo(b.Type);
        return cmp != 0 ? cmp : a.Kind.CompareTo(b.Kind);
    }

    /// <summary>
    /// Selection for <c>redact</c>: each occurrence's raw span, replaced by its label (short values whole-token
    /// only, brief T30). Overlaps and an entry's previous taken occurrence are checked on raw positions.
    /// </summary>
    /// <param name="decodeEscapes">#538: whether values spelled with JSON or YAML escapes are found too, and URL-encoded ones (#690).</param>
    /// <param name="wholeTokenShortValues">Brief B6 (D11): false for <see cref="RedactName"/>, which matches short values anywhere.</param>
    private SortedList<int, Span> Select(string text, bool wholeTokenShortValues = true, bool decodeEscapes = true)
    {
        SortedList<int, Span> taken = [];
        var hits = ViewHits(text, anyLineBreak: true);
        if (decodeEscapes)
        {
            AddDecodedHits(text, hits, encodings: true);
            AddEncodedHits(text, null, null, hits);
        }
        foreach (var (entry, spans) in Entries(text, hits, wholeTokenShortValues))
        {
            var replacement = RedactProcessor.Label(entry.Token, entry.Kind);
            var position = 0;
            foreach (var (s, e) in spans)
            {
                if (s < position || Overlaps(taken, s, e))
                    continue;
                taken.Add(s, new Span(s, e, replacement, entry.Token, entry.Kind));
                position = e;
            }
        }
        return taken;
    }

    /// <summary>
    /// Selection for <c>tocomment</c> on one line: an occurrence at <c>s</c> may be taken quoted
    /// (from <c>s − 1</c>) or bare (from <c>s</c>), as the regex finds it scanning left to right,
    /// with the regex's own checks run on the original line. Brief T50b (#394): an occurrence is taken only where
    /// <see cref="ToCommentProcessor.FillsBack"/> holds on the original line; a rejected one is returned apart and
    /// reserves its span against later attempts of its own entry only (as a match <c>Regex.Replace</c> kept),
    /// never against other entries.
    /// </summary>
    private (SortedList<int, Span> Taken, List<Span> Rejected) SelectToComment(string line)
    {
        SortedList<int, Span> taken = [];
        List<Span> rejected = [];
        // tocomment's own [-\w] boundary (AnchoredPatterns) already rejects every hit T30's rule rejects. Brief T60 (#312),
        // R22 (GLM r9 I-1): a value a merge set aside takes part in no selection, so it never reserves a span.
        foreach (var (entry, spans) in Entries(line, [.. RawHits(line).Where(h => !IsDiscardedHit(h.Hit))], wholeTokenShortValues: false))
        {
            var patterns = ToCommentProcessor.AnchoredPatterns(entry.Text);
            var replacement = ToCommentProcessor.Replacement(entry.Token);
            var envForm = entry.Kind.BaseKind() == VariantKind.Plain && !Apply.HasControlCharacter(entry.Text);
            List<(int At, int Alternative)> attempts = [];
            foreach (var (start, _) in spans)
            {
                attempts.Add((start - 1, 0));
                attempts.Add((start - 1, 1));
                attempts.Add((start, 2));
            }
            attempts.Sort();
            var position = 0;
            foreach (var (at, alternative) in attempts)
            {
                if (at < position)
                    continue;
                var match = patterns[alternative].Match(line, at);
                if (!match.Success)
                    continue;
                var end = at + match.Length;
                if (Overlaps(taken, at, end))
                    continue;
                var valueEnd = at + entry.Text.Length + (alternative < 2 ? 2 : 0);
                var span = new Span(at, end, replacement, entry.Token, entry.Kind);
                if (ToCommentProcessor.FillsBack(line[..at], line[valueEnd..end], line[end..], envForm))
                    taken.Add(at, span);
                else
                    rejected.Add(span);
                position = end;
            }
        }
        return (taken, rejected);
    }

    private static bool Overlaps(SortedList<int, Span> taken, int start, int end)
    {
        var keys = taken.Keys;
        int lo = 0, hi = keys.Count - 1, before = -1;
        while (lo <= hi)
        {
            var mid = (lo + hi) / 2;
            if (keys[mid] < end) { before = mid; lo = mid + 1; }
            else hi = mid - 1;
        }
        // 'before' is the last span starting before 'end'; spans don't overlap each other, so it is
        // the only candidate.
        return before >= 0 && taken.Values[before].End > start;
    }

    private static string Replace(string text, SortedList<int, Span> taken)
    {
        if (taken.Count == 0)
            return text;
        var result = new System.Text.StringBuilder(text.Length);
        var position = 0;
        foreach (var span in taken.Values)
        {
            result.Append(text, position, span.Start - position).Append(span.Replacement);
            position = span.End;
        }
        return result.Append(text, position, text.Length - position).ToString();
    }
}
