using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>Pins <see cref="ShortId.Of"/> to the inline expression it replaced, the throwing cases included.</summary>
public class ShortIdTests
{
    [Fact]
    public void Of_IsTheFirstEightLowercaseHexCharacters()
    {
        Assert.Equal("00abcdef", ShortId.Of([0x00, 0xAB, 0xCD, 0xEF, 0x12, 0x34]));
        Assert.Equal("ffffffff", ShortId.Of([0xFF, 0xFF, 0xFF, 0xFF]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    public void Of_AnIdShorterThanFourBytes_Throws(int length) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => ShortId.Of(new byte[length]));

    [Fact]
    public void Of_Null_Throws() => Assert.Throws<ArgumentNullException>(() => ShortId.Of(null!));
}
