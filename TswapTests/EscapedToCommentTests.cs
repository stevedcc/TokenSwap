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

    [Fact]
    public void APlainSpelling_IsReplaced_AndTheEscapedOneReported()
    {
        var report = Report("a: secret-value\nb: \"\\u0073ecret-value\"\n", ("s", "secret-value"));

        Assert.Equal("a: \"\"  # tswap: s\nb: \"\\u0073ecret-value\"\n", report.Content);
        Assert.Equal([new SkippedValue(2, 2, "s", SkippedReason.Escaped)], report.Skipped);
    }

    /// <summary>A value holding a backslash that is written as it is: replaced, and not reported as an escaped one.</summary>
    [Theory]
    [InlineData(@"C:\new\table-9")]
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

    [Theory]
    [InlineData("k: \"x\\nab12\"\n", 1)]
    [InlineData("k: \"x\\n xab12\"\n", 0)]
    [InlineData("k: \"\\u0061b12\"\n", 1)]
    [InlineData("k: \"x\\u0061b12\"\n", 0)]
    public void AShortValue_IsReportedOnlyWhereItStandsAlone(string content, int escaped) =>
        Assert.Equal(escaped, Report(content, ("s", "ab12")).Skipped.Count(s => s.Reason == SkippedReason.Escaped));
}
