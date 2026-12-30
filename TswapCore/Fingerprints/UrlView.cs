using System.Buffers;
using System.Text;

namespace TswapCore.Fingerprints;

/// <summary>
/// #690: text with URL encoding (RFC 3986, section 2.1) undone once, with each view unit's raw span:
/// <list type="bullet">
/// <item><c>%XX</c>, either case: the bytes of one character, read as UTF-8, give that character (both halves of a surrogate
/// pair map to all of them). Bytes that are no UTF-8 stay as they are written;</item>
/// <item><c>+</c> is a space when the caller asks (form encoding), else itself: the text doesn't say which, so a caller reads both ways;</item>
/// <item>anything else is itself, so a value of which a program encoded only some characters is found too.</item>
/// </list>
/// It has no state: decoding from the start of any unit gives the same units from there on.
/// </summary>
public static class UrlView
{
    /// <summary>Whether <paramref name="text"/> holds a <c>%</c> with two hex digits, or ends in what may become one.</summary>
    public static bool HoldsEncoded(ReadOnlySpan<char> text)
    {
        for (var i = text.IndexOf('%'); i >= 0;)
        {
            if (ByteAt(text, i) >= 0 || IsCut(text, i))
                return true;
            var next = text[(i + 1)..].IndexOf('%');
            i = next < 0 ? -1 : i + 1 + next;
        }
        return false;
    }

    /// <summary>
    /// Decodes <paramref name="text"/>; returns the view's length, at most the text's. A unit's raw span is
    /// <c>[rawStart, rawEnd)</c>. <paramref name="incompleteFrom"/>: where the text ends inside an encoded character (its units
    /// are the characters as written), or its length.
    /// </summary>
    public static int Decode(ReadOnlySpan<char> text, bool plusIsSpace, Span<char> view, Span<int> rawStart, Span<int> rawEnd, out int incompleteFrom)
    {
        var count = 0;
        incompleteFrom = text.Length;
        Span<byte> bytes = stackalloc byte[4];
        Span<char> units = stackalloc char[2];
        for (var i = 0; i < text.Length;)
        {
            if (text[i] != '%')
            {
                (view[count], rawStart[count], rawEnd[count]) = (plusIsSpace && text[i] == '+' ? ' ' : text[i], i, i + 1);
                count++;
                i++;
                continue;
            }
            var (length, end) = (0, i);
            var status = OperationStatus.NeedMoreData;
            Rune rune = default;
            while (status == OperationStatus.NeedMoreData && length < bytes.Length && ByteAt(text, end) is >= 0 and var next)
            {
                bytes[length++] = (byte)next;
                end += 3;
                status = Rune.DecodeFromUtf8(bytes[..length], out rune, out _);
            }
            if (status == OperationStatus.Done)
            {
                var n = rune.EncodeToUtf16(units);
                for (var u = 0; u < n; u++, count++)
                    (view[count], rawStart[count], rawEnd[count]) = (units[u], i, end);
                i = end;
                continue;
            }
            if (status == OperationStatus.NeedMoreData && incompleteFrom == text.Length && (end == text.Length || IsCut(text, end)))
                incompleteFrom = i;
            (view[count], rawStart[count], rawEnd[count]) = ('%', i, i + 1);
            count++;
            i++;
        }
        bytes.Clear();
        units.Clear();
        return count;
    }

    /// <summary>The byte of the <c>%XX</c> at <paramref name="at"/>, or -1.</summary>
    private static int ByteAt(ReadOnlySpan<char> text, int at) =>
        at + 2 < text.Length && text[at] == '%' && char.IsAsciiHexDigit(text[at + 1]) && char.IsAsciiHexDigit(text[at + 2])
            ? Digit(text[at + 1]) * 16 + Digit(text[at + 2])
            : -1;

    private static int Digit(char c) => c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;

    /// <summary>Whether <paramref name="text"/> ends in the <c>%</c> at <paramref name="at"/>, or in it and one hex digit.</summary>
    private static bool IsCut(ReadOnlySpan<char> text, int at) =>
        at < text.Length && text[at] == '%' && (at + 1 == text.Length || (at + 2 == text.Length && char.IsAsciiHexDigit(text[at + 1])));
}
