using TswapCore.Markers;
using Xunit;
using TswapCore.Extract;

namespace TswapTests.Markers;

/// <summary>Brief T73 Task 4 (#171): <see cref="MarkerFill.Verify"/> (D7) on filled texts written by hand.</summary>
public class MarkerFillVerifyTests
{
    private const string One = "pin: \"\"  # tswap: pin:plain\n";

    private static MarkerFill.FillTarget Plain(int start, string value) => new(start, start + 2, value, ScannedStyle.Plain, value);

    [Fact]
    public void HashAfterSpace_WrittenPlain_IsIndex0() =>
        Assert.Equal(0, MarkerFill.Verify(One, "pin: a #b  # tswap: pin:plain\n", [Plain(5, "a #b")]));

    [Fact]
    public void ColonSpace_WrittenPlain_IsIndex0() =>
        Assert.Equal(0, MarkerFill.Verify(One, "pin: x: y  # tswap: pin:plain\n", [Plain(5, "x: y")]));

    [Fact]
    public void MarkerCommentMoved_IsRefused() =>
        Assert.NotEqual(-1, MarkerFill.Verify(One, "pin: 1234\n# tswap: pin:plain\n", [Plain(5, "1234")]));

    /// <summary>
    /// The comment moved to the next line by the written text itself (a folded double-quoted value), still after content:
    /// its text and IsInline are unchanged and the untouched text too, so only D7(d)'s line comparison sees it.
    /// </summary>
    [Fact]
    public void MarkerCommentMovedByTheWrittenText_IsRefused() =>
        Assert.NotEqual(-1, MarkerFill.Verify(One, "pin: \"12\n  34\"  # tswap: pin:plain\n",
            [new MarkerFill.FillTarget(5, 7, "\"12\n  34\"", ScannedStyle.DoubleQuoted, "12 34")]));

    [Fact]
    public void UntouchedScalarChanged_IsRefused() =>
        Assert.NotEqual(-1, MarkerFill.Verify(One + "x: y\n", "pin: 1234  # tswap: pin:plain\nx: z\n", [Plain(5, "1234")]));

    [Fact]
    public void AliasRenamed_IsRefused()
    {
        const string original = "a: &a x\nb: &b y\ncopy: *a\npin: \"\"  # tswap: pin:plain\n";
        var filled = "a: &a x\nb: &b y\ncopy: *b\npin: 1234  # tswap: pin:plain\n";
        Assert.NotEqual(-1, MarkerFill.Verify(original, filled, [Plain(original.IndexOf("\"\"", StringComparison.Ordinal), "1234")]));
    }

    [Fact]
    public void AnchorAddedToAMapping_IsRefused()
    {
        const string original = "m:\n  k: v\npin: \"\"  # tswap: pin:plain\n";
        var filled = "m: &n\n  k: v\npin: 1234  # tswap: pin:plain\n";
        Assert.NotEqual(-1, MarkerFill.Verify(original, filled, [Plain(original.IndexOf("\"\"", StringComparison.Ordinal), "1234")]));
    }

    /// <summary>D7(e): YamlDotNet folds CRLF inside a quoted value, so only the untouched-text check sees this.</summary>
    [Fact]
    public void CrlfToLf_InsideAnUntouchedQuotedValue_IsRefused()
    {
        const string original = "q: \"a\r\n  b\"\r\npin: \"\"  # tswap: pin:plain\r\n";
        const string filled = "q: \"a\n  b\"\r\npin: 1234  # tswap: pin:plain\r\n";
        Assert.NotEqual(-1, MarkerFill.Verify(original, filled, [Plain(original.IndexOf("\"\"", StringComparison.Ordinal), "1234")]));
    }

    [Fact]
    public void TwoTargets_SecondBroken_IsIndex1()
    {
        const string original = "a: \"\"  # tswap: pin:plain\nb: \"\"  # tswap: pin:plain\n";
        const string filled = "a: 1234  # tswap: pin:plain\nb: a #b  # tswap: pin:plain\n";
        var second = original.IndexOf("b: \"\"", StringComparison.Ordinal) + 3;
        Assert.Equal(1, MarkerFill.Verify(original, filled, [Plain(3, "1234"), Plain(second, "a #b")]));
    }

    [Fact]
    public void CorrectFill_IsMinus1() =>
        Assert.Equal(-1, MarkerFill.Verify(One, "pin: 1234  # tswap: pin:plain\n", [Plain(5, "1234")]));

    [Fact]
    public void StructureRefusal_Text() =>
        Assert.Equal("Line 3: filling '# tswap: pin:x?' changed the file's structure; nothing was filled.",
            MarkerFill.StructureRefusal(3, "pin:x\u001B"));
}
