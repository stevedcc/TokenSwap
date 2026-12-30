using System.Buffers;
using System.Net;

namespace TswapCore.Fingerprints;

/// <summary>
/// #690: text with HTML's and XML's character references undone once (<c>&amp;amp;</c>, <c>&amp;#39;</c>, <c>&amp;#x2B;</c>, HTML 4's names),
/// with each view unit's raw span. What isn't a reference stays as it is. It has no state: decoding from the start of any unit gives
/// the same units from there on.
/// </summary>
public static class HtmlView
{
    /// <summary>The longest reference read, <c>&amp;</c> and <c>;</c> included: a numeric one with some leading zeros.</summary>
    public const int MaxReference = 12;

    private static readonly SearchValues<char> ReferenceChars = SearchValues.Create("#ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789");

    /// <summary>Whether <paramref name="text"/> holds a reference's shape, or ends in what may become one.</summary>
    public static bool Holds(ReadOnlySpan<char> text)
    {
        for (var from = 0; ;)
        {
            var at = text[from..].IndexOf('&');
            if (at < 0)
                return false;
            from += at + 1;
            if (LengthAt(text, from - 1) != 0)
                return true;
        }
    }

    /// <summary>
    /// Decodes <paramref name="text"/>; returns the view's length, at most the text's. A unit's raw span is <c>[rawStart, rawEnd)</c>
    /// (both halves of a surrogate pair have the reference's). <paramref name="incompleteFrom"/>: where the text ends inside a
    /// reference (its units are the characters as written), or its length.
    /// </summary>
    public static int Decode(ReadOnlySpan<char> text, Span<char> view, Span<int> rawStart, Span<int> rawEnd, out int incompleteFrom)
    {
        var count = 0;
        incompleteFrom = text.Length;
        for (var i = 0; i < text.Length;)
        {
            var length = text[i] == '&' ? LengthAt(text, i) : 0;
            if (length > 0 && WebUtility.HtmlDecode(text.Slice(i, length).ToString()) is { Length: 1 or 2 } decoded)
            {
                foreach (var c in decoded)
                {
                    (view[count], rawStart[count], rawEnd[count]) = (c, i, i + length);
                    count++;
                }
                i += length;
                continue;
            }
            if (length < 0)
                incompleteFrom = Math.Min(incompleteFrom, i);
            (view[count], rawStart[count], rawEnd[count]) = (text[i], i, i + 1);
            count++;
            i++;
        }
        return count;
    }

    /// <summary>The length of what has a reference's shape at the <c>&amp;</c> at <paramref name="at"/>; 0: none; -1: the text ends inside it.</summary>
    private static int LengthAt(ReadOnlySpan<char> text, int at)
    {
        var rest = text[(at + 1)..];
        var n = rest.IndexOfAnyExcept(ReferenceChars);
        if (n < 0)
            return rest.Length + 1 < MaxReference ? -1 : 0;
        return n >= 2 && rest[n] == ';' && n + 2 <= MaxReference ? n + 2 : 0;
    }
}
