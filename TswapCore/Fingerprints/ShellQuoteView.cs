namespace TswapCore.Fingerprints;

/// <summary>
/// #690: text with a <c>'</c> inside a shell's single quotes undone, with each view unit's raw span: <c>'\''</c> (bash's <c>set -x</c>,
/// most programs that print a command) and <c>'"'"'</c> (Python's <c>shlex.quote</c>) are one <c>'</c>. Everything else is itself. It has no state:
/// decoding from the start of any unit gives the same units from there on.
/// </summary>
public static class ShellQuoteView
{
    private const string Backslash = "'\\''", DoubleQuotes = "'\"'\"'";

    /// <summary>Whether <paramref name="text"/> holds one of the two, or ends in what may become one.</summary>
    public static bool Holds(ReadOnlySpan<char> text) =>
        text.Contains(Backslash, StringComparison.Ordinal) || text.Contains(DoubleQuotes, StringComparison.Ordinal) || CutAt(text) < text.Length;

    /// <summary>As <see cref="HtmlView.Decode"/>.</summary>
    public static int Decode(ReadOnlySpan<char> text, Span<char> view, Span<int> rawStart, Span<int> rawEnd, out int incompleteFrom)
    {
        var count = 0;
        incompleteFrom = text.Length;
        for (var i = 0; i < text.Length; count++)
        {
            var rest = text[i..];
            var length = rest[0] != '\'' ? 1
                : rest.StartsWith(Backslash, StringComparison.Ordinal) ? Backslash.Length
                : rest.StartsWith(DoubleQuotes, StringComparison.Ordinal) ? DoubleQuotes.Length : 1;
            if (length == 1 && IsCut(rest))
                incompleteFrom = Math.Min(incompleteFrom, i);
            (view[count], rawStart[count], rawEnd[count]) = (rest[0], i, i + length);
            i += length;
        }
        return count;
    }

    private static int CutAt(ReadOnlySpan<char> text)
    {
        for (var i = Math.Max(0, text.Length - DoubleQuotes.Length + 1); i < text.Length; i++)
            if (IsCut(text[i..]))
                return i;
        return text.Length;
    }

    /// <summary>Whether <paramref name="rest"/>, the text's end, is the beginning of one of the two.</summary>
    private static bool IsCut(ReadOnlySpan<char> rest) =>
        (rest.Length < Backslash.Length && Backslash.AsSpan().StartsWith(rest, StringComparison.Ordinal))
        || (rest.Length < DoubleQuotes.Length && DoubleQuotes.AsSpan().StartsWith(rest, StringComparison.Ordinal));
}
