namespace TswapCore.Fingerprints;

/// <summary>#543: how <see cref="FoldView.Decode"/> reads a line break with indentation after it.</summary>
public enum FoldReading
{
    /// <summary>A plain, single-quoted or <c>&gt;</c> scalar: one break is a space.</summary>
    Folded,

    /// <summary>A <c>|</c> block: each break is a line feed.</summary>
    Literal,

    /// <summary><see cref="Folded"/>, and the white space before the first break is dropped (plain and single-quoted; a block keeps it).</summary>
    Trimmed,
}

/// <summary>
/// #543: text as YAML reads a plain, single-quoted or block scalar, for values a program wrote that way, with each
/// view unit's raw span:
/// <list type="bullet">
/// <item><c>''</c> is one <c>'</c>, paired from the left (or two, as in a double-quoted scalar, when the caller asks);</item>
/// <item>a <em>run</em> is line breaks (CR LF, CR CR LF as a terminal prints it, LF, a lone CR) with the spaces and tabs
/// after them, when the text goes on indented. Folded (YAML 1.2.2 section 6.5, plain, quoted and <c>&gt;</c> scalars):
/// one break is a space, more are one line feed less than there are breaks. Literal (<c>|</c>): each is a line feed.
/// The text can't tell which applies, so a caller reads each way (<see cref="FoldReading"/>). A run longer than <see cref="RunLimit"/>, or one with no
/// indentation after it, isn't folded: each of its breaks is a line feed.</item>
/// </list>
/// It has no state: decoding from the start of any unit gives the same units from there on. A hold always falls on one
/// (never inside a doubled quote or a run), so a stream that holds back a possible value's first character loses nothing.
/// </summary>
public static class FoldView
{
    /// <summary>
    /// The longest run read as a line break inside a value (<see cref="FoldReading.Trimmed"/> counts the white space before
    /// it too): longer than any an emitter writes.
    /// </summary>
    public const int RunLimit = 256;

    /// <summary>Whether a view of <paramref name="text"/> differs from it by a doubled quote.</summary>
    public static bool HoldsDoubledQuote(ReadOnlySpan<char> text) => text.IndexOf("''", StringComparison.Ordinal) >= 0;

    /// <summary>Whether <paramref name="text"/> holds a line break followed by a space or a tab.</summary>
    public static bool HoldsIndentedBreak(ReadOnlySpan<char> text)
    {
        for (var from = 0; ;)
        {
            var at = text[from..].IndexOfAny('\r', '\n');
            if (at < 0 || from + at + 1 >= text.Length)
                return false;
            from += at + 1;
            if (text[from] is ' ' or '\t')
                return true;
        }
    }

    /// <summary>
    /// Whether a view of <paramref name="text"/> can hold a value its raw text doesn't: it has an indented line break, or a
    /// CR CR LF (a CR LF through a terminal), which no written form of a value has.
    /// </summary>
    public static bool HoldsBreakToRead(ReadOnlySpan<char> text) =>
        HoldsIndentedBreak(text) || text.IndexOf("\r\r\n", StringComparison.Ordinal) >= 0;

    /// <summary>Whether <paramref name="text"/> holds a space or a tab right before a line break (<see cref="FoldReading.Trimmed"/> may differ).</summary>
    public static bool HoldsSpaceBeforeBreak(ReadOnlySpan<char> text)
    {
        for (var from = 0; ;)
        {
            var at = text[from..].IndexOfAny('\r', '\n');
            if (at < 0)
                return false;
            if (from + at > 0 && text[from + at - 1] is ' ' or '\t')
                return true;
            from += at + 1;
        }
    }

    /// <summary>The start of the white space <paramref name="text"/> ends in, or its length when that is longer than a run can be.</summary>
    public static int TrailingSpace(ReadOnlySpan<char> text)
    {
        var start = text.TrimEnd(" \t\r\n").Length;
        return text.Length - start > RunLimit ? text.Length : start;
    }

    /// <summary>The start of the run <paramref name="text"/> ends in (its indentation may still follow), or its length.</summary>
    public static int TrailingRun(ReadOnlySpan<char> text)
    {
        var start = text.TrimEnd(" \t\r\n").Length;
        var firstBreak = text[start..].IndexOfAny('\r', '\n');
        return firstBreak < 0 || text.Length - start - firstBreak > RunLimit ? text.Length : start + firstBreak;
    }

    /// <summary>The line breaks in <paramref name="run"/>; CRs at its end count as one break (an LF may follow).</summary>
    public static int Breaks(ReadOnlySpan<char> run)
    {
        var n = 0;
        for (var i = 0; i < run.Length;)
        {
            var length = BreakLength(run, i);
            n += length > 0 ? 1 : 0;
            i += Math.Max(length, 1);
        }
        return n;
    }

    /// <summary>
    /// Decodes <paramref name="text"/>, in one <paramref name="reading"/>; returns the view's length, at most the
    /// text's. A unit's raw span is <c>[rawStart, rawEnd)</c>: every line feed of a folded run its whole run, the last one
    /// of a literal run its break and the indentation after it.
    /// </summary>
    /// <param name="beforeEscapes">#671: the view is decoded by <see cref="EscapeView"/> next, so a run it reads as an
    /// escaped line break (<see cref="IsEscapedBreak"/>) stays as it is.</param>
    /// <param name="insideEscapedBreak">For a view <see cref="EscapeView"/> decodes next: <paramref name="text"/> goes on inside an
    /// escaped line break, so the run it begins with stays as it is too (<see cref="ContinuesEscapedBreak"/>).</param>
    /// <param name="pairQuotes">False: <c>''</c> stays as it is, as in a double-quoted scalar.</param>
    public static int Decode(ReadOnlySpan<char> text, FoldReading reading, Span<char> view, Span<int> rawStart, Span<int> rawEnd,
        bool beforeEscapes = false, bool pairQuotes = true, bool insideEscapedBreak = false)
    {
        var count = 0;
        void Put(char c, int start, int end, Span<char> view, Span<int> rawStart, Span<int> rawEnd)
        {
            (view[count], rawStart[count], rawEnd[count]) = (c, start, end);
            count++;
        }
        var first = 0;
        if (insideEscapedBreak)
        {
            var run = text.IndexOfAnyExcept(" \t\r\n");
            for (first = run < 0 ? text.Length : run; count < first;)
                Put(text[count], count, count + 1, view, rawStart, rawEnd);
        }
        for (var i = first; i < text.Length;)
        {
            var c = text[i];
            if (pairQuotes && c == '\'' && i + 1 < text.Length && text[i + 1] == '\'')
            {
                Put('\'', i, i + 2, view, rawStart, rawEnd);
                i += 2;
                continue;
            }
            if (c is ' ' or '\t' && reading == FoldReading.Trimmed)
            {
                var spaces = text[i..].IndexOfAnyExcept(" \t\r\n");
                var after = spaces < 0 ? text.Length : i + spaces;
                if (!text[i..after].ContainsAny('\r', '\n'))
                {
                    for (; i < after; i++)
                        Put(text[i], i, i + 1, view, rawStart, rawEnd);
                    continue;
                }
            }
            else if (c is not ('\r' or '\n'))
            {
                Put(c, i, i + 1, view, rawStart, rawEnd);
                i++;
                continue;
            }
            var length = text[i..].IndexOfAnyExcept(" \t\r\n");
            var end = length < 0 ? text.Length : i + length;
            if (end == text.Length || end - i > RunLimit || text[end - 1] is not (' ' or '\t') || (beforeEscapes && IsEscapedBreak(text, i)))
            {
                while (i < end)
                {
                    // The line break a block's value ends in has no indentation after it: a line feed too, however it is printed.
                    var breakLength = beforeEscapes ? 0 : BreakLength(text[..end], i);
                    Put(breakLength > 0 ? '\n' : text[i], i, i + Math.Max(breakLength, 1), view, rawStart, rawEnd);
                    i += Math.Max(breakLength, 1);
                }
                continue;
            }
            if (reading != FoldReading.Literal)
            {
                var breaks = Breaks(text[i..end]);
                if (breaks == 1)
                    Put(' ', i, end, view, rawStart, rawEnd);
                for (var b = 1; b < breaks; b++)
                    Put('\n', i, end, view, rawStart, rawEnd);
            }
            else
            {
                for (var at = i; at < end;)
                {
                    var next = at + BreakLength(text[..end], at);
                    if (next == at)
                    {
                        at++; // indentation
                        continue;
                    }
                    Put('\n', at, next, view, rawStart, rawEnd);
                    at = next;
                }
                rawEnd[count - 1] = end;
            }
            i = end;
        }
        return count;
    }

    /// <summary>#671: whether a line break at <paramref name="at"/> is escaped: an odd number of backslashes right before it.</summary>
    public static bool IsEscapedBreak(ReadOnlySpan<char> text, int at) =>
        at >= 0 && at < text.Length && text[at] is '\r' or '\n' && (at - text[..at].TrimEnd('\\').Length) % 2 != 0;

    /// <summary>#671: whether <paramref name="text"/>, decoded from <paramref name="start"/>, begins inside an escaped line break.</summary>
    public static bool ContinuesEscapedBreak(ReadOnlySpan<char> text, EscapeState start) =>
        start.Kind == EscapeStateKind.InRun || (start.Carried == "\\" && text.Length > 0 && text[0] is '\r' or '\n');

    internal static int BreakLength(ReadOnlySpan<char> text, int at)
    {
        if (text[at] == '\n')
            return 1;
        if (text[at] != '\r')
            return 0;
        var crs = text[at..].IndexOfAnyExcept('\r');
        return crs < 0 ? text.Length - at : text[at + crs] == '\n' ? crs + 1 : 1;
    }
}
