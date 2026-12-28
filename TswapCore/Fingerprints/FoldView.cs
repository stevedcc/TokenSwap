namespace TswapCore.Fingerprints;

/// <summary>
/// #543: text as YAML reads a plain, single-quoted or block scalar, for values a program wrote that way, with each
/// view unit's raw span:
/// <list type="bullet">
/// <item><c>''</c> is one <c>'</c>, paired from the left;</item>
/// <item>a <em>run</em> is line breaks (CR LF, CR CR LF as a terminal prints it, LF, a lone CR) with the spaces and tabs
/// after them, when the text goes on indented. Folded (YAML 1.2.2 section 6.5, plain, quoted and <c>&gt;</c> scalars):
/// one break is a space, more are one line feed less than there are breaks. Literal (<c>|</c>): each is a line feed.
/// The text can't tell which applies, so a caller reads both. A run longer than <see cref="RunLimit"/>, or one with no
/// indentation after it, stays as it is.</item>
/// </list>
/// It has no state: decoding from any later character gives the same units from the next one on, so a stream that holds
/// back a possible value's first character loses nothing.
/// </summary>
public static class FoldView
{
    /// <summary>The longest run read as a line break inside a value: deeper than any indentation an emitter writes.</summary>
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
    /// Decodes <paramref name="text"/>, <paramref name="folded"/> or literally; returns the view's length, at most the
    /// text's. A unit's raw span is <c>[rawStart, rawEnd)</c>: every line feed of a folded run its whole run, the last one
    /// of a literal run its break and the indentation after it.
    /// </summary>
    public static int Decode(ReadOnlySpan<char> text, bool folded, Span<char> view, Span<int> rawStart, Span<int> rawEnd)
    {
        var count = 0;
        void Put(char c, int start, int end, Span<char> view, Span<int> rawStart, Span<int> rawEnd)
        {
            (view[count], rawStart[count], rawEnd[count]) = (c, start, end);
            count++;
        }
        for (var i = 0; i < text.Length;)
        {
            var c = text[i];
            if (c == '\'' && i + 1 < text.Length && text[i + 1] == '\'')
            {
                Put('\'', i, i + 2, view, rawStart, rawEnd);
                i += 2;
                continue;
            }
            if (c is not ('\r' or '\n'))
            {
                Put(c, i, i + 1, view, rawStart, rawEnd);
                i++;
                continue;
            }
            var length = text[i..].IndexOfAnyExcept(" \t\r\n");
            var end = length < 0 ? text.Length : i + length;
            if (end == text.Length || end - i > RunLimit || text[end - 1] is not (' ' or '\t'))
            {
                for (; i < end; i++)
                    Put(text[i], i, i + 1, view, rawStart, rawEnd);
                continue;
            }
            if (folded)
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

    private static int BreakLength(ReadOnlySpan<char> text, int at)
    {
        if (text[at] == '\n')
            return 1;
        if (text[at] != '\r')
            return 0;
        var crs = text[at..].IndexOfAnyExcept('\r');
        return crs < 0 ? text.Length - at : text[at + crs] == '\n' ? crs + 1 : 1;
    }
}
