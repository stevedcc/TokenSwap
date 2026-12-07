namespace TswapCore;

/// <summary>
/// Brief B4a (#171), D2: byte offsets of <c>Encoding.UTF8.GetBytes(text)</c> mapped to character (UTF-16 code unit)
/// offsets of <c>text</c>, with one forward cursor, so the mapping is linear in the text however many offsets are asked.
/// </summary>
internal static class Utf8Offsets
{
    /// <summary>
    /// Each of <paramref name="sortedByteOffsets"/> (non-decreasing; a repeated offset gives the same index again) as a
    /// character offset: 1 byte per character below U+0080, 2 below U+0800, 3 for every other BMP character (U+FEFF
    /// included), 4 for a surrogate pair, which advances two characters. A decreasing offset, one inside a character's
    /// bytes, or one past the end throws <see cref="InvalidOperationException"/> (an internal error; the message holds
    /// no text).
    /// </summary>
    public static int[] ToChars(string text, IReadOnlyList<int> sortedByteOffsets)
    {
        var result = new int[sortedByteOffsets.Count];
        var chars = 0;
        var bytes = 0;
        var previous = 0;
        for (var i = 0; i < sortedByteOffsets.Count; i++)
        {
            var offset = sortedByteOffsets[i];
            if (offset < previous)
                throw new InvalidOperationException("Byte offsets must be non-decreasing.");
            previous = offset;
            while (bytes < offset && chars < text.Length)
            {
                var c = text[chars];
                if (char.IsHighSurrogate(c) && chars + 1 < text.Length && char.IsLowSurrogate(text[chars + 1]))
                {
                    bytes += 4;
                    chars += 2;
                }
                else
                {
                    // A lone surrogate is encoded as U+FFFD, three bytes, as Encoding.UTF8 replaces it.
                    bytes += c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
                    chars++;
                }
            }
            if (bytes != offset)
                throw new InvalidOperationException(bytes < offset
                    ? "A byte offset is past the end of the text."
                    : "A byte offset is inside a character's bytes.");
            result[i] = chars;
        }
        return result;
    }
}
