using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>Brief B4a Task 1 (#171), D2: byte offsets of the UTF-8 encoding mapped to character offsets.</summary>
public class Utf8OffsetsTests
{
    // a, U+00E9, U+20AC, U+1F600, b: 1 + 2 + 3 + 4 + 1 bytes, 1 + 1 + 1 + 2 + 1 characters.
    private const string Text = "a\u00E9\u20AC\uD83D\uDE00b";

    [Fact]
    public void Utf8Offsets_Table()
    {
        Assert.Equal(11, System.Text.Encoding.UTF8.GetByteCount(Text));
        Assert.Equal([0, 1, 2, 3, 5, 6], Utf8Offsets.ToChars(Text, [0, 1, 3, 6, 10, 11]));
        Assert.Equal([2, 2], Utf8Offsets.ToChars(Text, [3, 3]));
        Assert.Throws<InvalidOperationException>(() => Utf8Offsets.ToChars(Text, [2]));
        Assert.Throws<InvalidOperationException>(() => Utf8Offsets.ToChars(Text, [12]));
        Assert.Throws<InvalidOperationException>(() => Utf8Offsets.ToChars(Text, [6, 3]));
        // Inside the surrogate pair's four bytes.
        Assert.Throws<InvalidOperationException>(() => Utf8Offsets.ToChars(Text, [8]));
    }

    [Fact]
    public void Utf8Offsets_Bom_IsThreeBytes() =>
        Assert.Equal([0, 1, 2], Utf8Offsets.ToChars("\uFEFF{}", [0, 3, 4]));

    [Fact]
    public void Utf8Offsets_Empty() => Assert.Empty(Utf8Offsets.ToChars("abc", []));
}
