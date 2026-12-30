using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>#538: <c>tocomment</c> reports a stored value spelled with JSON or YAML escapes and leaves it in place.</summary>
public sealed class EscapedToCommentTests
{
    private static ToCommentReport Report(string content, params (string Name, string Value)[] secrets) =>
        Redact.ToCommentReport(content, new SecretsDb(secrets.ToDictionary(s => s.Name, s => new Secret(s.Value, TestTime.Fixed, TestTime.Fixed, null, null))));

    [Theory]
    [InlineData("a: 1\nk: \"sec\\u0072et-value\"\n", 2, 2)]
    [InlineData("a: 1\nk: sec\\x72et-value # why\n", 2, 2)]
    [InlineData("k: \"secret-\\\n    value\"\nb: 1\n", 1, 2)]
    [InlineData("k: \"secret-\\\r\n    value\"\r\nb: 1\r\n", 1, 2)]
    public void AnEscapedSpelling_IsLeftAndReported(string content, int first, int last)
    {
        var report = Report(content, ("s", "secret-value"));

        Assert.Empty(report.Changes);
        Assert.Equal(content.Replace("\r\n", "\n"), report.Content);
        Assert.Equal([new SkippedValue(first, last, "s", SkippedReason.Escaped)], report.Skipped);
    }

    [Theory]
    [InlineData("it's-a-key-7", "k = 'it\\'s-a-key-7'\n")]
    [InlineData("esc\u001b[0m-key", "k = \"esc\\u{1b}[0m-key\"\n")]
    public void AProgrammingLanguagesSpelling_IsLeftAndReported(string value, string content)
    {
        var report = Report(content, ("s", value));

        Assert.Equal(content, report.Content);
        Assert.Equal([new SkippedValue(1, 1, "s", SkippedReason.Escaped)], report.Skipped);
    }

    [Fact]
    public void APlainSpelling_IsReplaced_AndTheEscapedOneReported()
    {
        var report = Report("a: secret-value\nb: \"\\u0073ecret-value\"\n", ("s", "secret-value"));

        Assert.Equal("a: \"\"  # tswap: s\nb: \"\\u0073ecret-value\"\n", report.Content);
        Assert.Equal([new SkippedValue(2, 2, "s", SkippedReason.Escaped)], report.Skipped);
    }

    /// <summary>One warning for a secret and line: a plain occurrence that is reported there stands for the escaped one too.</summary>
    [Fact]
    public void OnALineWithAReportOfTheSameSecret_NoSecondReport()
    {
        var report = Report("a: secret-value extra \"sec\\u0072et-value\"\n", ("s", "secret-value"));

        Assert.Equal([new SkippedValue(1, 1, "s", SkippedReason.NotWholeValue)], report.Skipped);
    }

    [Fact]
    public void TwoEscapedSpellingsOnOneLine_AreReportedOnce()
    {
        var report = Report("k: [\"sec\\u0072et-value\", \"\\u0073ecret-value\"]\n", ("s", "secret-value"));

        Assert.Equal([new SkippedValue(1, 1, "s", SkippedReason.Escaped)], report.Skipped);
    }

    /// <summary>A value holding a backslash that is written as it is: replaced, and not reported as an escaped one.</summary>
    [Theory]
    [InlineData(@"C:\new\table-9xyz")] // read as escapes it holds the other value, but its text was replaced
    [InlineData(@"pa\qss-word")]
    public void AValueWithItsOwnBackslash_IsReplacedOnly(string value)
    {
        var report = Report($"k: {value}\n", ("s", value), ("other", "able-9xyz"));

        Assert.Single(report.Changes);
        Assert.Empty(report.Skipped);
    }

    /// <summary>The value has no escape in it; the one before it is all that sets it apart.</summary>
    [Fact]
    public void AValueAfterAnEscape_IsReported()
    {
        var report = Report("k: \"x\\nsecret-value\"\n", ("s", "secret-value"));

        Assert.Empty(report.Changes);
        Assert.Equal(new SkippedValue(1, 1, "s", SkippedReason.Escaped), Assert.Single(report.Skipped));
    }

    [Fact]
    public void OneValueUnderTwoNames_IsReportedOnce()
    {
        var report = Report("k: \"sec\\u0072et-value\"\n", ("b", "secret-value"), ("a", "secret-value"));

        Assert.Equal([new SkippedValue(1, 1, "a", SkippedReason.Escaped)], report.Skipped);
    }

    /// <summary>A live name before a burned one, as <c>redact</c> labels it.</summary>
    [Fact]
    public void OneValueUnderALiveAndABurnedName_TheLiveOneIsReported()
    {
        var report = ToCommentDiscardedTests.Matcher(["a"], ("a", "secret-value"), ("b", "secret-value")).ToCommentReport("k: \"sec\\u0072et-value\"\n");

        Assert.Equal([new SkippedValue(1, 1, "b", SkippedReason.Escaped)], report.Skipped);
    }

    [Fact]
    public void AValueAMergeSetAside_GetsItsOwnReport()
    {
        var report = ToCommentDiscardedTests.Matcher([], ("a:discarded", "secret-value")).ToCommentReport("k: \"sec\\u0072et-value\"\n");

        Assert.Equal([new SkippedValue(1, 1, "a:discarded", SkippedReason.SetAside)], report.Skipped);
    }

    /// <summary>The comment after a replaced multi-line value stays in the file, moved up to the value's first line.</summary>
    [Fact]
    public void InTheTextKeptAfterAMultiLineValue_IsReported()
    {
        var report = Report("k: \"aa11\nbb22\"  # tswap: v  # see \"sec\\u0072et-value\"\n", ("v", "aa11\nbb22"), ("s", "secret-value"));

        Assert.Single(report.Changes);
        Assert.Contains("sec\\u0072et-value", report.Content, StringComparison.Ordinal);
        Assert.Equal([new SkippedValue(2, 2, "s", SkippedReason.Escaped)], report.Skipped);
    }

    /// <summary>In a block that is replaced whole, the escaped spelling goes with it.</summary>
    [Fact]
    public void InARemovedBlock_IsNotReported()
    {
        const string value = "one-line-here\nsec\\u0072et-value";
        var report = Report("k: |-\n  one-line-here\n  sec\\u0072et-value\nz: 1\n", ("v", value), ("s", "secret-value"));

        Assert.DoesNotContain("et-value", report.Content, StringComparison.Ordinal);
        Assert.Empty(report.Skipped);
    }

    /// <summary>The value's own backslash and a CR LF for its LF are no escapes: the other paths report it, once.</summary>
    [Fact]
    public void AValueWithABackslash_OverALineBreakWrittenOtherwise_IsNoEscapedOne()
    {
        var report = Report("see q\\w11\r\nbb22 done\r\nj: \"\\u0041\"\r\n", ("a", "q\\w11\nbb22"));

        Assert.Equal([new SkippedValue(1, 2, "a", SkippedReason.NotWholeValue)], report.Skipped);
    }

    /// <summary>Inside a longer word it isn't the value, however the word is written.</summary>
    [Theory]
    [InlineData("k: \"a\\x62cdef-ghij\"\n")]
    [InlineData("k: \"abcdef-ghij\"\n")]
    public void InsideALongerWord_IsNotReported(string content) => Assert.Empty(Report(content, ("s", "bcdef-ghij")).Skipped);

    [Theory]
    [InlineData("k: \"x\\nab12\"\n", 1)]
    [InlineData("k: \"x\\n xab12\"\n", 0)]
    [InlineData("k: \"\\u0061b12\"\n", 1)]
    [InlineData("k: \"x\\u0061b12\"\n", 0)]
    public void AShortValue_IsReportedOnlyWhereItStandsAlone(string content, int escaped) =>
        Assert.Equal(escaped, Report(content, ("s", "ab12")).Skipped.Count(s => s.Reason == SkippedReason.Escaped));
}
