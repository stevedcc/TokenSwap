using System.Buffers;
using System.Globalization;
using System.Net;
using System.Text;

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
        Span<char> units = stackalloc char[2];
        for (var i = 0; i < text.Length;)
        {
            var length = text[i] == '&' ? LengthAt(text, i) : 0;
            if (length > 0 && Character(text.Slice(i + 1, length - 2), units) is > 0 and var n)
            {
                foreach (var c in units[..n])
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
        units.Clear();
        return count;
    }

    /// <summary>What <c>&amp;name;</c> stands for, into <paramref name="units"/>; returns its length, 0 when there is no such reference.</summary>
    private static int Character(ReadOnlySpan<char> name, Span<char> units)
    {
        if (name[0] == '#')
        {
            var isHex = name[1] is 'x' or 'X';
            return uint.TryParse(name[(isHex ? 2 : 1)..], isHex ? NumberStyles.AllowHexSpecifier : NumberStyles.None, CultureInfo.InvariantCulture, out var number)
                   && number != 0 && Rune.TryCreate(number, out var rune)
                ? rune.EncodeToUtf16(units)
                : 0;
        }
        var common = name switch
        {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => '\0',
        };
        if (common != '\0')
        {
            units[0] = common;
            return 1;
        }
        // The other names of HTML 4, which are rare: this makes a string.
        if (WebUtility.HtmlDecode($"&{name};") is not { Length: 1 } decoded)
            return 0;
        units[0] = decoded[0];
        return 1;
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
