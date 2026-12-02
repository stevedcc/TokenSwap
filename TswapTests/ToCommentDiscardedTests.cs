using System.Text;
using TswapCore;
using TswapCore.Fingerprints;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 4, rulings R22 and R26: <c>tocomment</c> over an index holding values a merge set aside
/// (<c>name:discarded</c>, as <see cref="VaultView.BuildIndex(FingerprintKeys, string?)"/> builds it). Such a value never
/// reserves a span against another token, is never replaced, gets no marker, and every occurrence of it is reported once
/// (<see cref="SkippedReason.SetAside"/>) unless another token's replacement covers it whole or another token's report has
/// its span. Values are inert markers.
/// </summary>
public sealed class ToCommentDiscardedTests
{
    private static readonly byte[] Key = [.. Enumerable.Range(7, 32).Select(i => (byte)i)];

    /// <summary>The matcher over <paramref name="values"/> (token: <c>name</c>, <c>name:previous</c> or <c>name:discarded</c>).</summary>
    internal static SecretMatcher Matcher(IReadOnlyCollection<string> burned, params (string Token, string Value)[] values)
    {
        var keys = FingerprintKeys.Derive(Key);
        List<(string, bool, FingerprintSet)> sets = [];
        foreach (var (token, value) in values)
        {
            var previous = token.EndsWith(SecretsDb.PreviousSuffix, StringComparison.Ordinal);
            sets.Add((previous ? token[..^SecretsDb.PreviousSuffix.Length] : token, previous, Fingerprinter.Compute(Encoding.UTF8.GetBytes(value), keys)));
        }
        return new SecretMatcher(FingerprintIndex.Build(sets, keys), burned.ToHashSet(StringComparer.Ordinal));
    }

    private static ToCommentReport Report(string content, params (string Token, string Value)[] values) =>
        Matcher([], values).ToCommentReport(content);

    private static (int, int, string, SkippedReason)[] Skipped(ToCommentReport report) =>
        [.. report.Skipped.Select(s => (s.FirstLine, s.LastLine, s.Token, s.Reason))];

    private static (int, int, string, SkippedReason) SetAside(int first, string token, int? last = null) =>
        (first, last ?? first, token, SkippedReason.SetAside);

    private static (int, int, string, SkippedReason) NotWhole(int first, string token, int? last = null) =>
        (first, last ?? first, token, SkippedReason.NotWholeValue);

    private const string Xv = "xentry-Q7p2Lm9w";
    private const string Yv = "ycurrent-R4t8Kd3s";
    private const string Zv = "zentry-H5n1Vb6c";
    private const string Wv = "wcurrent-J2f9Xa4e";

    // ── the line path ───────────────────────────────────────────────────────────────

    [Fact]
    public void AnEntrysValueInProse_IsReportedSetAside_AndLeftInPlace()
    {
        var content = $"contact {Xv} for help\n";

        var report = Report(content, ("x:discarded", Xv));

        Assert.Equal([SetAside(1, "x:discarded")], Skipped(report));
        Assert.Empty(report.Changes);
        Assert.Equal(content, report.Content);
    }

    [Fact]
    public void AnEntrysValueAsAWholeValue_IsLeftInPlace_NoMarker()
    {
        var content = $"key: {Xv}\n";

        var report = Report(content, ("x:discarded", Xv));

        Assert.Equal([SetAside(1, "x:discarded")], Skipped(report));
        Assert.Equal(content, report.Content);
        Assert.DoesNotContain("tswap:", report.Content);
    }

    [Theory]
    [InlineData("contact {0} for help")]
    [InlineData("contact \"{0}\" for help")]
    public void AValueThatIsYsAndAnEntrysInProse_IsReportedOnceAsY(string line)
    {
        var report = Report(string.Format(line, Yv) + "\n", ("y", Yv), ("x:discarded", Yv));

        Assert.Equal([NotWhole(1, "y")], Skipped(report));
    }

    [Fact]
    public void AnEntrysValueAsAProperPartOfYsValueInProse_IsReportedBesideY()
    {
        var y = "pre-" + Xv + "-post";

        var report = Report($"contact {y} for help\n", ("y", y), ("x:discarded", Xv));

        Assert.Equal([SetAside(1, "x:discarded"), NotWhole(1, "y")], Skipped(report));
    }

    [Fact]
    public void AnEntryInsideARejectedSpanThatATakenSpanDropped_IsReported_AndStaysInTheFile()
    {
        // z is replaced; y starts inside z's value and runs past it (rejected, and dropped: a taken span overlaps it);
        // x's entry lies inside y's span, outside z's.
        const string z = "ZVAL.1234";
        const string y = "1234 # note XVAL5678";
        const string x = "XVAL5678";

        var report = Report($"key: {z} # note {x}\n", ("z", z), ("y", y), ("x:discarded", x));

        Assert.Equal("key: \"\"  # tswap: z # note XVAL5678\n", report.Content);
        Assert.Equal([SetAside(1, "x:discarded")], Skipped(report));
    }

    /// <summary>
    /// y holds x's entry value; y's span starts inside z's replaced value (rejected, and dropped by Reportable since the
    /// taken span overlaps it), so y's report never comes: the entry is reported itself (a rejected span that is not
    /// reported silences nothing).
    /// </summary>
    [Fact]
    public void AnEntryWhoseSameSpanRejectedSpanReportableDrops_IsReported()
    {
        const string z = "ZVAL.1234";
        const string shared = "1234 # note";

        var report = Report($"key: {z} # note\n", ("z", z), ("y", shared), ("x:discarded", shared));

        Assert.Equal("key: \"\"  # tswap: z # note\n", report.Content);
        Assert.Equal([SetAside(1, "x:discarded")], Skipped(report));
    }

    [Fact]
    public void AnEntryThatAReplacementCoversOnlyInPart_IsReported()
    {
        const string z = "ZVAL.1234";
        const string x = "1234 # note";

        var report = Report($"key: {z} # note\n", ("z", z), ("x:discarded", x));

        Assert.Equal("key: \"\"  # tswap: z # note\n", report.Content);
        Assert.Equal([SetAside(1, "x:discarded")], Skipped(report));
    }

    [Fact]
    public void AShortEntryInsideAWord_IsNoOccurrence_AloneInProseItIs_AndALongOneInsideAWordIs()
    {
        const string shortValue = "k3Pq9z";
        Assert.Empty(Report($"abc{shortValue}def\n", ("x:discarded", shortValue)).Skipped);
        Assert.Equal([SetAside(1, "x:discarded")], Skipped(Report($"use {shortValue} here\n", ("x:discarded", shortValue))));
        Assert.Equal([SetAside(1, "x:discarded")], Skipped(Report($"abc{Xv}def\n", ("x:discarded", Xv))));
    }

    [Fact]
    public void AValueThatIsBothXsAndZsEntry_IsReportedOnce_AsTheOrdinallyFirst()
    {
        var report = Report($"contact {Xv} for help\n", ("z:discarded", Xv), ("x:discarded", Xv));

        Assert.Equal([SetAside(1, "x:discarded")], Skipped(report));
    }

    /// <summary>Found by the invariant test: the base64url form inside the base64 form of one value two entries hold.</summary>
    [Fact]
    public void TheBase64OfAValueThatIsBothXsAndZsEntry_IsReportedOnce_AsTheOrdinallyFirst()
    {
        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(Xv + "1"));
        Assert.EndsWith("=", encoded);

        var report = Report($"K0={encoded}\n", ("z:discarded", Xv + "1"), ("x:discarded", Xv + "1"));

        Assert.Equal([SetAside(1, "x:discarded")], Skipped(report));
    }

    [Fact]
    public void AValueThatIsXsCurrentAndXsSameValueEntry_IsReplacedAsX_NoWarning()
    {
        var report = Report($"key: {Xv}\n", ("x", Xv), ("x:discarded", Xv));

        Assert.Equal("key: \"\"  # tswap: x\n", report.Content);
        Assert.Empty(report.Skipped);
    }

    [Fact]
    public void AnEntrysValueBesideYsCurrentValue_YIsReplaced_TheEntryLeftWithAWarning_ItsLineUnchanged()
    {
        var content = $"key: {Yv}\nother: {Xv}\n";

        var report = Report(content, ("y", Yv), ("x:discarded", Xv));

        Assert.Equal($"key: \"\"  # tswap: y\nother: {Xv}\n", report.Content);
        Assert.Equal([SetAside(2, "x:discarded")], Skipped(report));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AnEntryReservesNoSpan_ASharedValueIsReplacedAsTheOtherName_LineBlockAndMultiLine(bool yBurned)
    {
        // "db:discarded" sorts before "dbuser" (and, burned, the tie-breaks would read the entry as live).
        const string v = "shared-Pv5Tq8Zr";
        const string multi = "shared-line-one\nshared-line-two";
        var burned = yBurned ? new[] { "dbuser" } : [];
        var matcher = Matcher(burned, ("dbuser", v), ("db:discarded", v));
        var multiMatcher = Matcher(burned, ("dbuser", multi), ("db:discarded", multi));

        var line = matcher.ToCommentReport($"key: {v}\n");
        var block = matcher.ToCommentReport($"key: |\n  {v}\n");
        var multiLine = multiMatcher.ToCommentReport($"key: \"{multi}\"\n");

        Assert.Equal("key: \"\"  # tswap: dbuser\n", line.Content);
        Assert.Equal("key: \"\"  # tswap: dbuser\n", block.Content);
        Assert.Equal("key: \"\"  # tswap: dbuser\n", multiLine.Content);
        Assert.All(new[] { line, block, multiLine }, r => Assert.Empty(r.Skipped));
    }

    // ── ReportKept and the replaced lines ───────────────────────────────────────────

    private const string YMulti = "ymulti-line-one-A\nymulti-line-two-B";

    [Fact]
    public void AnEntryInTheTextAMultiLineReplacementKeeps_IsSetAside_NotNotWholeValue()
    {
        var report = Report($"note {Xv} key: \"{YMulti}\"\n", ("y", YMulti), ("x:discarded", Xv));

        Assert.Equal($"note {Xv} key: \"\"  # tswap: y\n", report.Content);
        Assert.Equal([SetAside(1, "x:discarded")], Skipped(report));
    }

    [Fact]
    public void InKeptText_AnEntryPartlyInsideWsRejectedSpan_IsReportedBesideW()
    {
        const string w = "WVAL.12345";
        const string x = "12345 now";

        var report = Report($"use {w} now key: \"{YMulti}\"\n", ("y", YMulti), ("w", w), ("x:discarded", x));

        Assert.Equal([NotWhole(1, "w"), SetAside(1, "x:discarded")], Skipped(report));
        Assert.StartsWith($"use {w} now key: \"\"  # tswap: y", report.Content);
    }

    [Fact]
    public void AnEntryStraddlingTheEdgeOfAReplacedMultiLineValue_IsReported_OnItsLine()
    {
        // First line: x starts in the kept text and ends inside y's value; last line: starts inside it, ends after.
        const string y = "ymulti-one-A\nymulti-two-B";
        var first = Report($"note ABCD key: \"{y}\"\n", ("y", y), ("x:discarded", "ABCD key: \"ymulti"));
        var last = Report($"key: \"{y}\" # tail-1234\n", ("y", y), ("x:discarded", "two-B\" # tail-1234"));

        Assert.Equal("note ABCD key: \"\"  # tswap: y\n", first.Content);
        Assert.Equal("key: \"\"  # tswap: y # tail-1234\n", last.Content);
        Assert.Equal([SetAside(1, "x:discarded")], Skipped(first));
        Assert.Equal([SetAside(2, "x:discarded")], Skipped(last));
    }

    // ── multi-line values ───────────────────────────────────────────────────────────

    [Fact]
    public void AnEntryAsAPartOfALineOfYsLeftMultiLineValue_IsReportedBesideY()
    {
        const string y = "yline-one-AAAA\nyline-two-BBBB";

        var report = Report($"see {y} here\n", ("y", y), ("x:discarded", "two-BBBB"));

        Assert.Equal([NotWhole(1, "y", 2), SetAside(2, "x:discarded")], Skipped(report));
    }

    [Fact]
    public void AMultiLineEntryWithTheSameSpanAsYsLeftOccurrence_IsSilent()
    {
        const string y = "yline-one-AAAA\nyline-two-BBBB";

        var report = Report($"see {y} here\n", ("y", y), ("x:discarded", y));

        Assert.Equal([NotWhole(1, "y", 2)], Skipped(report));
    }

    /// <summary>
    /// Code review t4r1 (MiMo Finding 1): two entries of different values whose multi-line occurrences overlap without
    /// being equal are two occurrences, each reported over its own lines (neither takes a span from the other).
    /// </summary>
    [Fact]
    public void TwoOverlappingMultiLineEntriesOfDifferentValues_AreEachReported()
    {
        const string p1 = "partone-AAAA1", p2 = "parttwo-BBBB2", p3 = "partthree-CC3";

        var report = Report($"{p1}\n{p2}\n{p3}\n", ("x:discarded", $"{p1}\n{p2}"), ("z:discarded", $"{p2}\n{p3}"));

        Assert.Equal([SetAside(1, "x:discarded", 2), SetAside(2, "z:discarded", 3)], Skipped(report));
    }

    private const string P1 = "partone-AAAA1", P2 = "parttwo-BBBB2", P3 = "partthree-CC3";

    /// <summary>Code review t4r2 (MiMo F2): one multi-line value two entries hold is one occurrence, of the ordinally first.</summary>
    [Fact]
    public void AMultiLineValueThatIsBothXsAndZsEntry_IsReportedOnce_AsTheOrdinallyFirst()
    {
        var report = Report($"see {P1}\n{P2} here\n", ("z:discarded", $"{P1}\n{P2}"), ("x:discarded", $"{P1}\n{P2}"));

        Assert.Equal([SetAside(1, "x:discarded", 2)], Skipped(report));
    }

    /// <summary>
    /// Code review t4r2: two entries of one secret (one token, x:discarded) whose multi-line values overlap without one
    /// containing the other are two occurrences; folding them as forms of one value would leave line 3 unreported.
    /// </summary>
    [Fact]
    public void TwoOverlappingMultiLineEntriesOfOneSecret_AreEachReported()
    {
        var report = Report($"{P1}\n{P2}\n{P3}\n", ("x:discarded", $"{P1}\n{P2}"), ("x:discarded", $"{P2}\n{P3}"));

        Assert.Equal([SetAside(1, "x:discarded", 2), SetAside(2, "x:discarded", 3)], Skipped(report));
    }

    /// <summary>Code review t4r2 (MiMo F2): an entry's value inside another entry of the same secret is one occurrence.</summary>
    [Fact]
    public void AMultiLineEntryInsideAnotherOfTheSameSecret_IsOneOccurrence()
    {
        var report = Report($"{P1}\n{P2}\n{P3}\n", ("x:discarded", $"{P1}\n{P2}\n{P3}"), ("x:discarded", $"{P2}\n{P3}"));

        Assert.Equal([SetAside(1, "x:discarded", 3)], Skipped(report));
    }

    /// <summary>The line path's twin of <see cref="TwoOverlappingMultiLineEntriesOfOneSecret_AreEachReported"/>.</summary>
    [Fact]
    public void TwoOverlappingEntriesOfOneSecret_OnOneLine_AreEachReported()
    {
        var report = Report("say AAAA-BBBB-11 # BBBB-11-CCCC2\n", ("x:discarded", "AAAA-BBBB-11"), ("x:discarded", "BBBB-11 # BBBB"));

        Assert.Equal([SetAside(1, "x:discarded"), SetAside(1, "x:discarded")], Skipped(report));
    }

    /// <summary>
    /// Code review t4r2 (MiMo F4): z's entry is x's multi-line value with its quotes, so both occurrences have one span
    /// (x's extended to its quotes): one occurrence, of the ordinally first token, as on the line path.
    /// </summary>
    [Fact]
    public void TwoMultiLineEntriesWithOneQuotedSpan_AreOneOccurrence()
    {
        var report = Report($"say \"{P1}\n{P2}\" here\n", ("z:discarded", $"\"{P1}\n{P2}\""), ("x:discarded", $"{P1}\n{P2}"));

        Assert.Equal([SetAside(1, "x:discarded", 2)], Skipped(report));
    }

    /// <summary>
    /// Controller ruling (T60 Task 4 r3): a token's line hit (here its whitespace-stripped form) inside its own reported
    /// multi-line occurrence is folded into it: one report, over the occurrence's lines, never the brief's former
    /// same-token double. Values with whitespace line breaks around one line of text.
    /// </summary>
    [Theory]
    [InlineData("ABCDEFGH12\n\n", 3)]
    [InlineData("ABCDEFGH12\n \n", 3)]
    [InlineData("\nABCDEFGH12", 2)]
    [InlineData("ABCDEFGH12\n", 2)]
    [InlineData("ABCDEFGH12\r\n", 2)] // code review t4r4 (MiMo Minor 4): the fold over CRLF
    public void AValueWhoseTextIsOnOneLine_WithLineBreaksAroundIt_IsReportedOnce_OverItsLines(string value, int lastLine)
    {
        // The CRLF row: the line after the closing quote ends in CRLF too.
        var content = $"k0: \"{value}\"\n".Replace("\r\n\"\n", "\r\n\"\r\n");

        var report = Report(content, ("x:discarded", value));

        Assert.Equal([SetAside(1, "x:discarded", lastLine)], Skipped(report));
        // R22 (code review t4r4 nit): never replaced, no marker.
        Assert.Empty(report.Changes);
        Assert.Equal(content.Replace("\r\n", "\n"), report.Content);
    }

    /// <summary>
    /// Code review t4r4 (GLM Important 1): the controller's r3 fold takes in only a line hit wholly inside its token's
    /// reported multi-line occurrence. x's secret holds a multi-line value and a one-line value; the one-line value on a
    /// line of its own, and on the multi-line value's last line but outside its span, is reported on its own.
    /// </summary>
    [Theory]
    [InlineData("k0: \"{0}\"\nk1: {1}\n", 3)]
    [InlineData("k0: \"{0}\" # {1}\n", 2)]
    public void AOneLineValueOfASecret_OutsideItsReportedMultiLineValue_IsReportedOnItsOwn(string template, int line)
    {
        var report = Report(string.Format(template, $"{P1}\n{P2}", Xv), ("x:discarded", $"{P1}\n{P2}"), ("x:discarded", Xv));

        Assert.Equal([SetAside(1, "x:discarded", 2), SetAside(line, "x:discarded")], Skipped(report));
    }

    /// <summary>Code review t4r4 (MiMo Minor 3): two disjoint values of one secret stay two reports (the ruling's second half).</summary>
    [Fact]
    public void TwoDisjointValuesOfOneSecret_OnOneLine_AreTwoReports()
    {
        var report = Report($"say {Xv} and {Zv} here\n", ("x:discarded", Xv), ("x:discarded", Zv));

        Assert.Equal([SetAside(1, "x:discarded"), SetAside(1, "x:discarded")], Skipped(report));
    }

    /// <summary>
    /// Code review t4r4 (GLM Minor 2): a multi-line value that overlaps itself (its last line is its first) gives
    /// overlapping occurrences of one token and one text: one occurrence, reported over all their lines.
    /// </summary>
    [Fact]
    public void AMultiLineEntryOverlappingItself_IsOneOccurrence_OverAllItsLines()
    {
        var report = Report("Lone-AAAA1\nLone-AAAA1\nLone-AAAA1\n", ("x:discarded", "Lone-AAAA1\nLone-AAAA1"));

        Assert.Equal([SetAside(1, "x:discarded", 3)], Skipped(report));
    }

    /// <summary>
    /// Code review t4r3 (MiMo Minor 2): two values of one secret, one inside the other, the inner one's span extended by a
    /// quote to start where the outer one's raw span does: still one occurrence on the line path.
    /// </summary>
    [Fact]
    public void AnEntryInsideAnotherOfTheSameSecret_WhoseQuoteExtendsItsSpan_IsOneOccurrence()
    {
        var report = Report("k0: \"BCDEFGHI\"\n", ("x:discarded", "\"BCDEFGHI"), ("x:discarded", "BCDEFGHI"));

        Assert.Equal([SetAside(1, "x:discarded")], Skipped(report));
    }

    /// <summary>
    /// Code review t4r3 (MiMo Minor 3): x holds V1 and V2 (V2 inside V1), z holds V2's text: placed once as V1, one
    /// occurrence, of x, as on the line path (one span under several tokens is grouped before anything else).
    /// </summary>
    [Fact]
    public void AMultiLineValueInsideAnotherOfXs_WhichZAlsoHolds_IsOneOccurrence()
    {
        var report = Report($"{P1}\n{P2}\n{P3}\n", ("x:discarded", $"{P1}\n{P2}\n{P3}"), ("x:discarded", $"{P2}\n{P3}"),
            ("z:discarded", $"{P2}\n{P3}"));

        Assert.Equal([SetAside(1, "x:discarded", 3)], Skipped(report));
    }

    /// <summary>
    /// Code review t4r3 (GLM Minor 1): a periodic value overlaps itself (two hits of one text, one token, on one line):
    /// one occurrence, one warning. Two different values of one secret overlapping on a line stay two.
    /// </summary>
    [Fact]
    public void APeriodicEntryOverlappingItselfOnALine_IsOneOccurrence()
    {
        var report = Report("k: ABCDABCDABCD\n", ("x:discarded", "ABCDABCD"));

        Assert.Equal([SetAside(1, "x:discarded")], Skipped(report));
    }

    private const string V1 = "block-one-AAAA", V2 = "block-two-BBBB";

    /// <summary>
    /// Controller ruling (T60 Task 4 r5): a literal block is read as YAML reads it: a whitespace-only line keeps the spaces
    /// beyond the block's indentation as content. A value holding such a line is the block's value (a value a merge set
    /// aside: reported once over its content lines).
    /// </summary>
    [Fact]
    public void ABlockHoldingAnEntryWithASpacesOnlyLine_IsReportedOnce()
    {
        var content = $"key: |\n  {V1}\n   \n  {V2}\n";

        var report = Report(content, ("x:discarded", $"{V1}\n \n{V2}"));

        Assert.Equal([SetAside(2, "x:discarded", 4)], Skipped(report));
        Assert.Equal(content, report.Content);
    }

    /// <summary>The live twin: a current value with a spaces-only line, in a block, is adopted as any other T20 block value.</summary>
    [Fact]
    public void ABlockHoldingACurrentValueWithASpacesOnlyLine_IsAdopted()
    {
        var report = Report($"key: |\n  {V1}\n   \n  {V2}\nnext: 1\n", ("x", $"{V1}\n \n{V2}"));

        Assert.Equal("key: \"\"  # tswap: x\nnext: 1\n", report.Content);
        Assert.Empty(report.Skipped);
    }

    /// <summary>A whitespace-only line shorter than the indentation, and one holding exactly it, are empty content lines.</summary>
    [Theory]
    [InlineData(" ")]
    [InlineData("  ")]
    [InlineData("")]
    public void ABlockWithAnEmptyLine_ShorterThanOrAtTheIndent_HoldsAnEmptyLine(string blank)
    {
        var report = Report($"key: |\n  {V1}\n{blank}\n  {V2}\nnext: 1\n", ("x", $"{V1}\n\n{V2}"));

        Assert.Equal("key: \"\"  # tswap: x\nnext: 1\n", report.Content);
        Assert.Empty(report.Skipped);
    }

    /// <summary>
    /// Code review t4r5 (MiMo Minor 2): the self-overlap fold is transitive. Three chained hits of a periodic value are
    /// one occurrence, on one line and over several.
    /// </summary>
    [Fact]
    public void ThreeChainedHitsOfAPeriodicEntry_AreOneOccurrence()
    {
        var line = Report("k: ABCDABCDABCDABCD\n", ("x:discarded", "ABCDABCD"));
        var multi = Report("Lone-AAAA1\nLone-AAAA1\nLone-AAAA1\nLone-AAAA1\n", ("x:discarded", "Lone-AAAA1\nLone-AAAA1"));

        Assert.Equal([SetAside(1, "x:discarded")], Skipped(line));
        Assert.Equal([SetAside(1, "x:discarded", 4)], Skipped(multi));
    }

    private static (int, int, string, SkippedReason) Unread(int line) => (line, line, "", SkippedReason.UnreadBlockHeader);

    private static (int, int, string, SkippedReason) Ambiguous(int line) => (line, line, "", SkippedReason.AmbiguousBlock);

    /// <summary>
    /// Code review t4r6 (GLM Important 1, MiMo Finding 2): the r5 reader's fail-closed refusals, a leading blank line
    /// longer than the indentation, and a tab inside a line's indentation (blank or not): not adopted, and never silent,
    /// for a current value and a value a merge set aside alike.
    /// </summary>
    /// <remarks>
    /// Controller ruling r7: the value is then found by the safety net, whose report over its lines replaces the block
    /// warning (one report per occurrence); a block holding no known value keeps the warning (the CLI row).
    /// </remarks>
    [Theory]
    [InlineData("key: |\n   \n  {0}\n  {1}\nnext: 1\n", "\n{0}\n{1}", 3, 4)]
    [InlineData("key: |\n  {0}\n \t\n  {1}\nnext: 1\n", "{0}\n\n{1}", 2, 4)]
    [InlineData("key: |\n  {0}\n \t{1}\nnext: 1\n", "{0}\n{1}", 2, 3)]
    public void ABlockTswapRefusesToRead_IsLeftAndReported_ForACurrentValueAndAnEntry(string template, string valueTemplate, int first, int last)
    {
        var content = string.Format(template, V1, V2);
        var value = string.Format(valueTemplate, V1, V2);

        foreach (var token in new[] { "x", "x:discarded" })
        {
            var report = Report(content, (token, value));

            Assert.Equal(content, report.Content);
            Assert.Empty(report.Changes);
            Assert.Equal([(first, last, token, SkippedReason.UnconvertedValue)], Skipped(report));
        }
        Assert.Equal([Ambiguous(1)], Skipped(Report(content, ("other", "unrelated-marker-1"))));
    }

    /// <summary>
    /// Controller ruling (T60 Task 4 r6, fail closed, bounded): a block scalar whose header tswap doesn't read is reported
    /// on its header line, whatever it holds; its value is not read as a whole (a follow-up reads these headers). Controller
    /// ruling r7: when the block holds a multi-line value tswap knows, the safety net's report for that value replaces the
    /// header warning (one report per occurrence); an unrelated block keeps the header warning.
    /// </summary>
    [Theory]
    [InlineData("key: |2\n")]
    [InlineData("key: |2-\n")]
    [InlineData("key: &a |\n")]
    [InlineData("key: !tag |\n")]
    [InlineData("key: |  # note\n")]
    [InlineData("key: >\n")]
    [InlineData("- |\n")]
    public void ABlockWithAHeaderTswapDoesntRead_IsReportedOnItsHeaderLine(string header)
    {
        var content = header + $"  {V1}\n  {V2}\n";

        foreach (var token in new[] { "x", "x:discarded" })
        {
            var report = Report(content, (token, $"{V1}\n{V2}"));

            Assert.Equal(content, report.Content);
            Assert.Equal([(2, 3, token, SkippedReason.UnconvertedValue)], Skipped(report));
        }
        Assert.Equal([Unread(1)], Skipped(Report(content, ("other", "unrelated-marker-1"))));
    }

    /// <summary>
    /// Controller ruling (T60 Task 4 r7, fail closed): the safety net. A multi-line value tswap holds, in a block no other
    /// path reads (whatever its header or indentation), is found by its whitespace-stripped form and reported once over
    /// its lines; nothing is converted. Live values and values a merge set aside alike.
    /// </summary>
    [Theory]
    [InlineData("items:\n  - key: |\n      {0}\n      {1}\n    sib: x\n", 3, 4)] // a compact entry with a sibling key (GLM I1)
    [InlineData("key: |\n    {0}\n    {1}\n  # note\nnext: 1\n", 2, 3)] // a comment line between the indentations
    [InlineData("key: |#note\n  {0}\n  {1}\n", 2, 3)] // a comment glued to the header (MiMo I1)
    [InlineData("key: |2#c\n  {0}\n  {1}\n", 2, 3)]
    [InlineData("ke#y: |\n  {0}\n  {1}\n", 2, 3)] // a key holding '#'
    [InlineData("list:\n  - |\n    {0}\n    {1}\n", 3, 4)] // nested under a list
    [InlineData("key: &anchor |\n  {0}\n  {1}\n", 2, 3)] // an anchor
    [InlineData("key: >\n  {0}\n  {1}\n", 2, 3)] // folded: the stripped form ignores how the lines are joined
    [InlineData("key: |\n  {0}\n  {1}\n  extra line\n", 2, 3)] // code review t4r8 (GLM 4): a plain block holding the value plus a line
    public void AMultiLineValueInABlockNoPathReads_IsReportedOnceByTheSafetyNet(string template, int first, int last)
    {
        var content = string.Format(template, V1, V2);

        foreach (var token in new[] { "x", "x:discarded" })
        {
            var report = Report(content, (token, $"{V1}\n{V2}"));

            Assert.Equal(content, report.Content);
            Assert.Empty(report.Changes);
            Assert.Equal([(first, last, token, SkippedReason.UnconvertedValue)], Skipped(report));
        }
    }

    /// <summary>
    /// Code review t4r8 (MiMo Important 1, GLM 3): a short multi-line value (under 8 characters) delimited where it stands
    /// is found by the safety net too (T30's rule: short values only where delimited, as everywhere else).
    /// </summary>
    [Theory]
    [InlineData("key: |#c\n  a1\n  b2\n", 2, 3)]
    [InlineData("h#y: |\n  a1\n  b2\n", 2, 3)]
    [InlineData("items:\n  - key: |\n      a1\n      b2\n    sib: x\n", 3, 4)]
    [InlineData("key: |\n    a1\n    b2\n  # note\n", 2, 3)]
    public void AShortMultiLineValueInABlockNoPathReads_IsReportedByTheSafetyNet(string content, int first, int last)
    {
        foreach (var token in new[] { "x", "x:discarded" })
        {
            var report = Report(content, (token, "a1\nb2"));
            Assert.Equal([(first, last, token, SkippedReason.UnconvertedValue)], Skipped(report));
            // Reported, never converted (code review t4r9, MiMo Minor 5).
            Assert.Equal(content, report.Content);
            Assert.Empty(report.Changes);
        }
        // Undelimited (inside a word on both edges), it is no occurrence (T30).
        Assert.Empty(Report("key: |#c\n  za1\n  b2z\n", ("x", "a1\nb2")).Skipped);
    }

    /// <summary>
    /// Code review t4r8 (MiMo Minor 2): the stripped form twice in a block, once over two lines and once glued to it on the
    /// last line: the two-line occurrence is reported. The glued one is on one line, so the net (which reports only hits
    /// over several lines) has no occurrence of it, and the line path's word boundary gives it no span (code review t4r9,
    /// MiMo Minor 2: the net itself has no word boundary for a long value; a glued form over two lines is reported).
    /// </summary>
    [Fact]
    public void AStrippedFormTwiceInABlock_TheTwoLineOccurrenceIsReported()
    {
        const string v = "QaoOCXJSnhbwcg\nQbIJAhc6rGdI5p";
        var report = Report("u0: |  # c\n  QaoOCXJSnhbwcg\n  QbIJAhc6rGdI5pQaoOCXJSnhbwcgQbIJAhc6rGdI5p\n", ("x", v));

        Assert.Equal([(2, 3, "x", SkippedReason.UnconvertedValue)], Skipped(report));
        Assert.Empty(report.Unreplaced);
    }

    /// <summary>
    /// Whole-feature review r1 (GLM Minor, the safety-net label): a value left in a file that both an entry of db and the
    /// secret dbuser hold is reported under dbuser, as run, redact and tocomment's other paths label it.
    /// </summary>
    [Fact]
    public void TheSafetyNet_OfAValueAnEntryAndAnotherSecretShare_NamesTheOtherSecret()
    {
        const string v = "QaoOCXJSnhbwcg\nQbIJAhc6rGdI5p";
        var report = Report("u0: |  # c\n  QaoOCXJSnhbwcg\n  QbIJAhc6rGdI5pQaoOCXJSnhbwcgQbIJAhc6rGdI5p\n", ("db:discarded", v), ("dbuser", v));

        Assert.Equal([(2, 3, "dbuser", SkippedReason.UnconvertedValue)],
            Skipped(report).Where(s => s.Item4 == SkippedReason.UnconvertedValue).ToArray());
    }

    /// <summary>Code review t4r8 (GLM 2): an encoded form on a line of the value no longer silences the value.</summary>
    [Fact]
    public void AnEncodedFormOnALineOfTheValue_SilencesNothing()
    {
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("AAAA\nBBBB"));
        var report = Report($"key: |\n  {b64} AAAA\n  BBBB\n", ("x", "AAAA\nBBBB"));

        Assert.Equal([new UnreplacedLine(2, "x")], report.Unreplaced);
        Assert.Equal([(2, 3, "x", SkippedReason.UnconvertedValue)], Skipped(report));
    }

    /// <summary>
    /// Code review t4r8 (GLM 1): a live value the selection dropped, on the same lines as the selected one's report, is
    /// reported: another value's report over its lines covers it only when that occurrence has its span.
    /// </summary>
    [Fact]
    public void AValueTheSelectionDropped_OnTheSameLinesAsAnother_IsReported()
    {
        var report = Matcher([], ("s1", "one-x\ntwo-x"), ("s2", "Aone-x\ntwo")).ToCommentReport("k: Aone-x\ntwo-x\n");

        Assert.Equal([(1, 2, "s1", SkippedReason.NotWholeValue), (1, 2, "s2", SkippedReason.UnconvertedValue)], Skipped(report));
    }

    /// <summary>
    /// Code review t4r8 (MiMo Minor 3, GLM 5): the net folds as R26 "Once": two overlapping values of one secret stay two
    /// reports; one value under two tokens is the ordinally first's. The "inside" case is the one-line fold (code review
    /// t4r9): its inner value is on one line, so the net has no hit of it; the line path's SetAside report of it on line 3
    /// lies inside the outer value's net occurrence and folds into it. And a CRLF file (GLM 9). The net's containment and
    /// self-overlap clauses have their own rows below.
    /// </summary>
    [Fact]
    public void TheSafetyNetFoldsAsR26Once()
    {
        var overlap = Report($"key: |#c\n  {P1}\n  {P2}\n  {P3}\n", ("x:discarded", $"{P1}\n{P2}"), ("x:discarded", $"{P2}\n{P3}"));
        var inside = Report("key: |#c\n  AB\n  CDEFGHIJ\n", ("x:discarded", "AB\nCDEFGHIJ"), ("x:discarded", "CDEFGHIJ"));
        var shared = Report($"key: |#c\n  {V1}\n  {V2}\n", ("z:discarded", $"{V1}\n{V2}"), ("x:discarded", $"{V1}\n{V2}"));
        var crlf = Report($"key: |#c\r\n  {V1}\r\n  {V2}\r\n", ("x", $"{V1}\n{V2}"));

        Assert.Equal([(2, 3, "x:discarded", SkippedReason.UnconvertedValue), (3, 4, "x:discarded", SkippedReason.UnconvertedValue)], Skipped(overlap));
        Assert.Equal([(2, 3, "x:discarded", SkippedReason.UnconvertedValue)], Skipped(inside));
        Assert.Equal([(2, 3, "x:discarded", SkippedReason.UnconvertedValue)], Skipped(shared));
        Assert.Equal([(2, 3, "x", SkippedReason.UnconvertedValue)], Skipped(crlf));
    }

    /// <summary>
    /// Code review t4r9 (MiMo Important 1, GLM 1): a multi-line value of one secret inside another of its multi-line values,
    /// in a block no path reads: one net occurrence, the outer one (R26 "Once", containment).
    /// </summary>
    [Fact]
    public void TheSafetyNet_AMultiLineValueInsideAnotherOfItsSecret_IsOneReport()
    {
        const string content = "key: |#c\n  ABCDEFGHIJ\n  KLMNOPQRST\n  UVWXYZabcd\n";
        var report = Report(content, ("x:discarded", "ABCDEFGHIJ\nKLMNOPQRST\nUVWXYZabcd"), ("x:discarded", "FGHIJ\nKLMNO"));

        Assert.Equal([(2, 4, "x:discarded", SkippedReason.UnconvertedValue)], Skipped(report));
        Assert.Equal(content, report.Content);
    }

    /// <summary>
    /// Code review t4r9 (MiMo Important 1): a periodic value whose text overlaps itself in the file is one occurrence over
    /// the union (R26 "Once", one text's self-overlap), not two.
    /// </summary>
    [Fact]
    public void TheSafetyNet_AValueOverlappingItself_IsOneReportOverTheUnion()
    {
        const string content = "u0: |  # c\n  Lone-AAAA1\n  Lone-AAAA1\n  Lone-AAAA1\n";
        var report = Report(content, ("x", "Lone-AAAA1\nLone-AAAA1"));

        Assert.Equal([(2, 4, "x", SkippedReason.UnconvertedValue)], Skipped(report));
        Assert.Equal(content, report.Content);
    }

    [Fact]
    public void APlainLiteralBlock_GetsNoUnreadBlockReport()
    {
        var report = Report($"key: |\n  {V1}\n  {V2}\nnext: 1\n", ("other", "unrelated-marker-1"));

        Assert.Empty(report.Skipped);
    }

    /// <summary>Code review t4r6 (GLM Minor 3): the self-overlap fold compares matched text, so a CRLF file folds too.</summary>
    [Fact]
    public void AMultiLineEntryOverlappingItself_InACrlfFile_IsOneOccurrence()
    {
        var report = Report("Lone-AAAA1\r\nLone-AAAA1\r\nLone-AAAA1\r\n", ("x:discarded", "Lone-AAAA1\nLone-AAAA1"));

        Assert.Equal([SetAside(1, "x:discarded", 3)], Skipped(report));
    }

    [Fact]
    public void AMultiLineEntryAlone_IsReportedOnceOverItsLines()
    {
        const string x = "xline-one-AAAA\nxline-two-BBBB";

        var report = Report($"see {x} here\nnext\n", ("x:discarded", x));

        Assert.Equal([SetAside(1, "x:discarded", 2)], Skipped(report));
    }

    // ── T20 literal blocks ──────────────────────────────────────────────────────────

    [Fact]
    public void ABlockEqualOnlyToAnEntry_OneLineAndThree_IsLeftInPlace_ReportedOnce()
    {
        var one = $"key: |\n  {Xv}\nnext: 1\n";
        var three = "key: |\n  xblock-one-AAAA\n  xblock-two-BBBB\n  xblock-three-CC\nnext: 1\n";

        var oneReport = Report(one, ("x:discarded", Xv));
        var threeReport = Report(three, ("x:discarded", "xblock-one-AAAA\nxblock-two-BBBB\nxblock-three-CC\n"));

        Assert.Equal([SetAside(2, "x:discarded")], Skipped(oneReport));
        Assert.Equal(one, oneReport.Content);
        Assert.Equal([SetAside(2, "x:discarded", 4)], Skipped(threeReport));
        Assert.Equal(three, threeReport.Content);
    }

    /// <summary>
    /// Code review t4r1 (GLM I1): a value whose only line break is its trailing one, in a clip or keep block: its raw span
    /// (the content line with its line break) is also a multi-line occurrence of the block's own token, which the
    /// block's one report covers.
    /// </summary>
    [Theory]
    [InlineData("key: |\n  xblock-one-AAAA\nnext: 1\n")]
    [InlineData("key: |+\n  xblock-one-AAAA\nnext: 1\n")]
    public void ABlockEqualOnlyToAnEntryEndingInALineBreak_IsReportedOnce(string content)
    {
        var report = Report(content, ("x:discarded", "xblock-one-AAAA\n"));

        Assert.Equal([SetAside(2, "x:discarded")], Skipped(report));
        Assert.Equal(content, report.Content);
    }

    [Fact]
    public void AStripChompedBlockEqualOnlyToAnEntry_IsReportedOnce()
    {
        var content = "key: |-\n  xblock-one-AAAA\n  xblock-two-BBBB\n  xblock-three-CC\nnext: 1\n";

        var report = Report(content, ("x:discarded", "xblock-one-AAAA\nxblock-two-BBBB\nxblock-three-CC"));

        Assert.Equal([SetAside(2, "x:discarded", 4)], Skipped(report));
    }

    [Fact]
    public void ABlockEqualToBothXsAndZsEntry_IsReportedOnce_AsX()
    {
        const string value = "xblock-one-AAAA\nxblock-two-BBBB\nxblock-three-CC\n";
        var three = "key: |\n  xblock-one-AAAA\n  xblock-two-BBBB\n  xblock-three-CC\n";
        var one = $"key: |\n  {Xv}\n";

        Assert.Equal([SetAside(2, "x:discarded", 4)], Skipped(Report(three, ("z:discarded", value), ("x:discarded", value))));
        Assert.Equal([SetAside(2, "x:discarded")], Skipped(Report(one, ("z:discarded", Xv), ("x:discarded", Xv))));
    }

    [Fact]
    public void ABlockEqualOnlyToXsEntry_WithZsEntryInsideALine_ReportsBoth()
    {
        var content = "key: |\n  xblock-one-AAAA\n  xblock-two-BBBB\n";

        var report = Report(content, ("x:discarded", "xblock-one-AAAA\nxblock-two-BBBB\n"), ("z:discarded", "two-BBBB"));

        Assert.Equal([SetAside(2, "x:discarded", 3), SetAside(3, "z:discarded")], Skipped(report));
    }

    [Fact]
    public void ABlockEqualToBurnedYsValueAndXsEntry_AndTheSameAsALine_AreReplacedAsY()
    {
        var matcher = Matcher(["y"], ("y", Yv), ("x:discarded", Yv));

        Assert.Equal("key: \"\"  # tswap: y\n", matcher.ToCommentReport($"key: |\n  {Yv}\n").Content);
        Assert.Equal("key: \"\"  # tswap: y\n", matcher.ToCommentReport($"key: {Yv}\n").Content);
        Assert.Empty(matcher.ToCommentReport($"key: |\n  {Yv}\n").Skipped);
        Assert.Empty(matcher.ToCommentReport($"key: {Yv}\n").Skipped);
    }

    [Fact]
    public void ABlockEqualToAnEntry_BesideYsReplacedValue_IsLeftWithTheWarning()
    {
        var content = $"key: {Yv}\nblock: |\n  {Xv}\n";

        var report = Report(content, ("y", Yv), ("x:discarded", Xv));

        Assert.Equal($"key: \"\"  # tswap: y\nblock: |\n  {Xv}\n", report.Content);
        Assert.Equal([SetAside(3, "x:discarded")], Skipped(report));
    }

    // ── block content and continuation lines ────────────────────────────────────────

    private static string B64(string value) => Convert.ToBase64String(Encoding.UTF8.GetBytes(value));

    [Fact]
    public void ABlockContentLineWithAnEncodedValueAndAnEntry_IsKept_TheEntrySetAside_NotInBlockScalar()
    {
        var content = $"data: |\n  {B64(Yv)} {Xv}\n";
        var withThird = $"data: |\n  {B64(Yv)} {Xv} {Wv}\n";

        var report = Report(content, ("y", Yv), ("x:discarded", Xv));
        var third = Report(withThird, ("y", Yv), ("x:discarded", Xv), ("w", Wv));

        Assert.Equal([new UnreplacedLine(2, "y")], report.Unreplaced);
        Assert.Equal([SetAside(2, "x:discarded")], Skipped(report));
        Assert.Equal(content, report.Content);
        Assert.Equal([(2, 2, "w", SkippedReason.InBlockScalar), SetAside(2, "x:discarded")], Skipped(third));
    }

    [Fact]
    public void AContinuationLineHoldingAnEntry_IsCommentedOut_AsT63Does()
    {
        const string x = "Xentrybase64Q7p2Lm9wAbCd";
        var content = $"key: {Yv}\n    {x}\nnext: 1\n";

        var report = Report(content, ("y", Yv), ("x:discarded", x));

        Assert.Equal($"key: \"\"  # tswap: y\n    # {x}\nnext: 1\n", report.Content);
        Assert.Equal([(2, 2, "x:discarded", SkippedReason.ContinuationLine)], Skipped(report));
        Assert.DoesNotContain("tswap: x:discarded", report.Content);
    }

    [Fact]
    public void AContinuationRun_StopsAtTheFirstLineOfAMultiLineEntry_LeftAndReportedOnce()
    {
        const string x = "Xmultibase64Q7p2Lm9wAb\nXmultibase64second12345";
        var content = $"key: {Yv}\n    Xmultibase64Q7p2Lm9wAb\nXmultibase64second12345\n";

        var report = Report(content, ("y", Yv), ("x:discarded", x));

        Assert.Equal($"key: \"\"  # tswap: y\n    Xmultibase64Q7p2Lm9wAb\nXmultibase64second12345\n", report.Content);
        Assert.Equal([SetAside(2, "x:discarded", 3)], Skipped(report));
    }
}
