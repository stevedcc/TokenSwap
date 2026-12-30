using System.Buffers.Text;
using System.Text;
using System.Text.Unicode;

namespace TswapCore.Fingerprints;

/// <summary>
/// #690: HTTP Basic credentials in a text (RFC 7617): the word <c>Basic</c> in any case, white space, then the base64 (or
/// base64url) of <c>user:password</c>, with its padding or without.
/// </summary>
public static class BasicCredentials
{
    /// <summary>The most characters of base64 that are read; a longer run is no credential (servers take about 8 KiB of headers in all).</summary>
    public const int MaxLength = 4096;

    private const string Scheme = "Basic";
    private const int MaxSpaces = 8;

    /// <summary>
    /// The next credential of <paramref name="text"/> whose scheme starts at <paramref name="from"/> or later, as the span of its base64;
    /// false when there is none. <paramref name="from"/> moves past what was read.
    /// </summary>
    public static bool Next(ReadOnlySpan<char> text, ref int from, out int start, out int end)
    {
        while (NextScheme(text, ref from) is >= 0 and var scheme)
        {
            (start, end) = Run(text, scheme);
            if (end > start && end - start <= MaxLength)
            {
                from = end;
                return true;
            }
        }
        (start, end) = (0, 0);
        return false;
    }

    /// <summary>Where a credential begins (its scheme) that <paramref name="text"/> may not hold whole, or the text's length.</summary>
    public static int PendingFrom(ReadOnlySpan<char> text)
    {
        // The last scheme decides: what follows an earlier one ends before it.
        for (var from = Math.Max(0, text.Length - Scheme.Length - MaxSpaces - MaxLength); NextScheme(text, ref from) is >= 0 and var scheme;)
        {
            var (start, end) = Run(text, scheme);
            if (end == text.Length && end - start <= MaxLength && start - scheme - Scheme.Length <= MaxSpaces)
                return scheme;
        }
        for (var length = Math.Min(Scheme.Length - 1, text.Length); length > 0; length--)
            if (text[^length..].Equals(Scheme.AsSpan(0, length), StringComparison.OrdinalIgnoreCase) && StartsWord(text, text.Length - length))
                return text.Length - length;
        return text.Length;
    }

    /// <summary>What the base64 <paramref name="run"/> holds, as UTF-8 or else as Latin-1; false when it isn't base64.</summary>
    public static bool TryDecode(ReadOnlySpan<char> run, out string text)
    {
        text = "";
        var digits = run.TrimEnd('=');
        if (digits.Length % 4 == 1 || digits.Length > MaxLength)
            return false;
        Span<char> url = stackalloc char[digits.Length];
        digits.Replace(url, '+', '-');
        url.Replace('/', '_');
        Span<byte> bytes = stackalloc byte[MaxLength / 4 * 3];
        try
        {
            if (!Base64Url.TryDecodeFromChars(url, bytes, out var n))
                return false;
            text = Utf8.IsValid(bytes[..n]) ? Encoding.UTF8.GetString(bytes[..n]) : Encoding.Latin1.GetString(bytes[..n]);
            return true;
        }
        catch (FormatException)
        {
            return false; // bits left over that aren't zero
        }
        finally
        {
            url.Clear();
            bytes.Clear();
        }
    }

    private static int NextScheme(ReadOnlySpan<char> text, ref int from)
    {
        while (from < text.Length)
        {
            var at = text[from..].IndexOf(Scheme, StringComparison.OrdinalIgnoreCase);
            if (at < 0)
                break;
            at += from;
            from = at + Scheme.Length;
            if (StartsWord(text, at))
                return at;
        }
        from = text.Length;
        return -1;
    }

    private static bool StartsWord(ReadOnlySpan<char> text, int at) => at == 0 || !TokenBoundary.IsWordChar(text[at - 1]);

    /// <summary>The base64 after the scheme at <paramref name="scheme"/>; empty when something else, or too much white space, follows it.</summary>
    private static (int Start, int End) Run(ReadOnlySpan<char> text, int scheme)
    {
        var start = scheme + Scheme.Length;
        while (start < text.Length && text[start] is ' ' or '\t')
            start++;
        var end = start;
        if (start > scheme + Scheme.Length && start - scheme - Scheme.Length <= MaxSpaces)
        {
            while (end < text.Length && (char.IsAsciiLetterOrDigit(text[end]) || text[end] is '+' or '/' or '-' or '_'))
                end++;
            for (var padding = 0; padding < 2 && end < text.Length && text[end] == '='; padding++)
                end++;
        }
        return (start, end);
    }
}
