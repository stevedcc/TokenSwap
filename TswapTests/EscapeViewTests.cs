using TswapCore.Fingerprints;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T77 (#528), Task 1: <see cref="EscapeView"/> decodes JSON (RFC 8259) and YAML 1.2.2 double-quoted escapes and
/// YAML's escaped line breaks once, giving each view unit the raw span it came from. Fixtures with a backslash are C# raw
/// string literals (the characters as the child prints them); non-ASCII characters are built from code points.
/// </summary>
public sealed class EscapeViewTests
{
    private const string LF = "\n", CR = "\r", SP = " ", TAB = "\t";
    private static readonly string NEL = U(0x85), LS = U(0x2028), PS = U(0x2029);

    private static string U(params int[] units) => new([.. units.Select(u => (char)u)]);
    private static string Spaces(int n) => new(' ', n);

    private static EscapeState InEscape(string carried) => new(EscapeStateKind.InEscape, carried, false);
    private static EscapeState InRun(bool afterCr) => new(EscapeStateKind.InRun, "", afterCr);

    private static (string View, int[] Start, int[] End, int[] Codes, bool AllText) Decode(string text, EscapeState? from = null)
    {
        var start = from ?? EscapeState.Start;
        var capacity = start.Carried.Length + text.Length;
        var view = new char[capacity];
        var rawStart = new int[capacity];
        var rawEnd = new int[capacity];
        var codes = new int[text.Length + 1];
        var n = EscapeView.Decode(text, start, view, rawStart, rawEnd, codes, out var allText);
        return (new string(view, 0, n), rawStart[..n], rawEnd[..n], codes, allText);
    }

    private static void Spans(string text, string expectedView, params (int Start, int End)[] spans) =>
        SpansFrom(text, EscapeState.Start, expectedView, spans);

    private static void SpansFrom(string text, EscapeState from, string expectedView, params (int Start, int End)[] spans)
    {
        var (view, start, end, _, _) = Decode(text, from);
        Assert.Equal(expectedView, view);
        Assert.Equal(spans.Length, view.Length);
        for (var i = 0; i < spans.Length; i++)
            Assert.True(spans[i] == (start[i], end[i]), $"unit {i} of '{text}': expected {spans[i]}, got ({start[i]}, {end[i]})");
    }

    private static void Unit(string text, string expectedView, int unit, (int Start, int End) span, EscapeState? from = null)
    {
        var (view, start, end, _, _) = Decode(text, from);
        Assert.Equal(expectedView, view);
        Assert.True(span == (start[unit], end[unit]), $"unit {unit}: expected {span}, got ({start[unit]}, {end[unit]})");
    }

    // -- escapes --

    [Fact]
    public void Decode_EscapedQuote_OneUnitWithItsWholeEscape() => Spans("""a\"b""", "a\"b", (0, 1), (1, 3), (3, 4));

    [Fact]
    public void Decode_JsonShortEscapes()
    {
        (string, string)[] all =
        [
            (@"\""", "\""), (@"\\", "\\"), (@"\/", "/"), (@"\b", U(0x08)), (@"\f", U(0x0C)), (@"\n", U(0x0A)), (@"\r", U(0x0D)), (@"\t", U(0x09)),
        ];
        foreach (var (text, unit) in all)
            Spans(text, unit, (0, 2));
    }

    [Fact]
    public void Decode_YamlShortEscapes()
    {
        (string, string)[] all =
        [
            (@"\0", U(0x00)), (@"\a", U(0x07)), (@"\v", U(0x0B)), (@"\e", U(0x1B)), (@"\N", U(0x85)), (@"\_", U(0xA0)),
            (@"\L", U(0x2028)), (@"\P", U(0x2029)), (@"\" + SP, U(0x20)), (@"\" + TAB, U(0x09)),
        ];
        foreach (var (text, unit) in all)
            Spans(text, unit, (0, 2));
    }

    [Fact]
    public void Decode_UnicodeEscape_EitherCase()
    {
        Spans(@"\u00e9", U(0xE9), (0, 6));
        Spans(@"\u00E9", U(0xE9), (0, 6));
    }

    [Fact]
    public void Decode_SurrogatePairEscapes_EitherCase()
    {
        foreach (var text in new[] { @"\ud83d\ude00", @"\uD83D\uDE00", @"\uD83d\uDe00" })
            Spans(text, U(0xD83D, 0xDE00), (0, 6), (6, 12));
    }

    [Fact]
    public void Decode_LongUnicodeEscape_AboveTheBmp_BothUnitsMapToTheWholeEscape()
    {
        Spans(@"\U0001F600", U(0xD83D, 0xDE00), (0, 10), (0, 10));
        Spans(@"\U0001f600", U(0xD83D, 0xDE00), (0, 10), (0, 10));
    }

    [Fact]
    public void Decode_LongUnicodeEscape_InTheBmp() => Spans(@"\U000000E9", U(0xE9), (0, 10));

    [Fact]
    public void Decode_HexEscape_IsTheCodePoint_EitherCase()
    {
        Spans(@"\xe9", U(0xE9), (0, 4));
        Spans(@"\xE9", U(0xE9), (0, 4));
    }

    [Fact]
    public void Decode_LoneSurrogates_Kept()
    {
        Spans(@"\ud83d x", U(0xD83D) + " x", (0, 6), (6, 7), (7, 8));
        Spans(@"\ude00\ud83d", U(0xDE00, 0xD83D), (0, 6), (6, 12));
        Spans(@"\uDC00", U(0xDC00), (0, 6));
        Spans(@"\U0000D800", U(0xD800), (0, 10));
    }

    // -- escaped line breaks --

    [Fact]
    public void Decode_EscapedBreak_DropsTheBreakAndTheIndent()
    {
        Spans(@"ab\" + LF + "   cd", "abcd", (0, 1), (1, 2), (7, 8), (8, 9));
        Unit(@"ab\" + LF + Spaces(300) + "cd", "abcd", 2, (304, 305));
    }

    [Fact]
    public void Decode_StackedEscapedBreaks_OneRun() =>
        Spans(@"a\" + LF + Spaces(10) + @"\" + LF + Spaces(10) + "b", "ab", (0, 1), (25, 26));

    [Fact]
    public void Decode_EmptyLineInsideAStackedRun_GivesALineFeed() =>
        Spans(@"a\" + LF + "  " + @"\" + LF + LF + "  b", "a\nb", (0, 1), (7, 8), (10, 11));

    [Fact]
    public void Decode_CrLfBreakThenEmptyLines() =>
        Spans(@"ab\" + CR + LF + LF + "  " + LF + " cd", "ab\n\ncd", (0, 1), (1, 2), (5, 6), (8, 9), (10, 11), (11, 12));

    [Fact]
    public void Decode_LoneCrAndCrLf_AreLineBreaks()
    {
        Spans(@"ab\" + CR + "cd", "abcd", (0, 1), (1, 2), (4, 5), (5, 6));
        Spans(@"ab\" + CR + LF + "cd", "abcd", (0, 1), (1, 2), (5, 6), (6, 7));
    }

    [Fact]
    public void Decode_WhiteSpaceBeforeTheBackslash_Kept() => Spans(@"x \" + LF + "y", "x y", (0, 1), (1, 2), (4, 5));

    [Fact]
    public void Decode_NelLsPs_AfterABackslash_AreEscapedBreaks()
    {
        Spans(@"ab\" + NEL + "cd", "abcd", (0, 1), (1, 2), (4, 5), (5, 6));
        Spans(@"ab\" + LS + "cd", "abcd", (0, 1), (1, 2), (4, 5), (5, 6));
        Spans(@"ab\" + PS + "  cd", "abcd", (0, 1), (1, 2), (6, 7), (7, 8));
    }

    [Fact]
    public void Decode_EmptyLineEndingInNel_GivesALineFeed()
    {
        Spans(@"a\" + LF + NEL + "b", "a\nb", (0, 1), (3, 4), (4, 5));
        Spans(@"a\" + LF + NEL + "  b", "a\nb", (0, 1), (3, 4), (6, 7));
    }

    [Fact]
    public void Decode_EmptyLineEndingInLs_GivesLs() => Spans(@"a\" + LF + LS + "b", "a" + LS + "b", (0, 1), (3, 4), (4, 5));

    // -- once, malformed, literal --

    [Fact]
    public void Decode_DecodedBackslash_NeverStartsAnotherEscape() =>
        Spans(@"\\u0041", @"\u0041", (0, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7));

    [Fact]
    public void Decode_MalformedThenValid() =>
        Spans(@"\u12\u00e9", @"\u12" + U(0xE9), (0, 1), (1, 2), (2, 3), (3, 4), (4, 10));

    [Fact]
    public void Decode_UnknownOrMalformed_AsWritten()
    {
        foreach (var text in new[] { @"\q", @"\x4G", @"\U00110000", @"\uZZZZ", @"\" })
            Spans(text, text, [.. Enumerable.Range(0, text.Length).Select(i => (i, i + 1))]);
    }

    // -- from a carried state --

    [Fact]
    public void Decode_FromInEscape_TheCompletedUnitBeganBeforeTheWindow() =>
        SpansFrom("0020ab", InEscape(@"\u"), " ab", (-1, 4), (4, 5), (5, 6));

    [Fact]
    public void Decode_FromALoneBackslash_TheWindowStartedInsideADoubleBackslash() =>
        SpansFrom(@"\u0041", InEscape(@"\"), @"\u0041", (-1, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6));

    [Fact]
    public void Decode_FromInRun_ContinuesTheRun() =>
        SpansFrom("  " + @"\" + LF + " b", InRun(false), "b", (5, 6));

    [Fact]
    public void Decode_FromInRunAfterCr_TheLineFeedCompletesTheCrLf() =>
        SpansFrom(LF + "b", InRun(true), "b", (1, 2));

    [Fact]
    public void Decode_FromInRunWithoutCr_ALineFeedIsAnEmptyLine() =>
        SpansFrom(LF + "b", InRun(false), "\nb", (0, 1), (1, 2));

    [Fact]
    public void Decode_FromInEscape_HexCompleted() =>
        SpansFrom("41", InEscape(@"\u00"), "A", (-1, 2));

    [Fact]
    public void Decode_FromInEscape_NotCompleted_CarriedUnitsLiteral() =>
        SpansFrom("zz", InEscape(@"\u00"), @"\u00zz", (-1, 0), (-1, 0), (-1, 0), (-1, 0), (0, 1), (1, 2));

    [Fact]
    public void Decode_FromInEscape_StillIncompleteAtTheEnd_AllLiteral() =>
        SpansFrom("0", InEscape(@"\u0"), @"\u00", (-1, 0), (-1, 0), (-1, 0), (0, 1));

    // -- state codes --

    [Fact]
    public void StateCodes_InsideAnEscape_NameItsStart()
    {
        var (_, _, _, codes, allText) = Decode(@"x\u0020ab");
        Assert.Equal([0, 0, 4, 4, 4, 4, 4, 0, 0, 0], codes);
        Assert.False(allText);
    }

    [Fact]
    public void StateCodes_EscapeThenRunAfterCr()
    {
        var (_, _, _, codes, allText) = Decode(@"a\" + CR + "b");
        Assert.Equal([0, 0, 4, 2, 0], codes);
        Assert.False(allText);
    }

    [Fact]
    public void StateCodes_ContinuingTheCarriedEscape()
    {
        var (_, _, _, codes, allText) = Decode(@"\u0", InEscape(@"\"));
        Assert.Equal([-1, 0, 0, 0], codes);
        Assert.False(allText);
    }

    [Fact]
    public void StateCodes_PlainText_AllText()
    {
        var (_, _, _, codes, allText) = Decode("abc");
        Assert.Equal([0, 0, 0, 0], codes);
        Assert.True(allText);
    }

    // -- StateAt --

    [Fact]
    public void StateAt_Rows()
    {
        Assert.Equal(EscapeState.Start, EscapeView.StateAt(@"x\u0020ab", EscapeState.Start, 1));
        Assert.Equal(InEscape(@"\"), EscapeView.StateAt(@"x\u0020ab", EscapeState.Start, 2));
        Assert.Equal(InEscape(@"\u0"), EscapeView.StateAt(@"x\u0020ab", EscapeState.Start, 4));
        Assert.Equal(EscapeState.Start, EscapeView.StateAt(@"x\u0020ab", EscapeState.Start, 7));
        Assert.Equal(InEscape(@"\"), EscapeView.StateAt(@"a\\b", EscapeState.Start, 2));
        Assert.Equal(EscapeState.Start, EscapeView.StateAt(@"a\\b", EscapeState.Start, 3));
        foreach (var index in new[] { 3, 4, 5 })
            Assert.Equal(InRun(false), EscapeView.StateAt(@"a\" + LF + "  b", EscapeState.Start, index));
        Assert.Equal(InRun(true), EscapeView.StateAt(@"a\" + CR, EscapeState.Start, 3));
    }

    // -- IncompleteFrom --

    [Fact]
    public void IncompleteFrom_Rows()
    {
        foreach (var text in new[] { @"ab\", @"ab\u", @"ab\u0", @"ab\u00", @"ab\u00e", @"ab\x", @"ab\x4", @"ab\U", @"ab\U0001F60" })
            Assert.True(EscapeView.IncompleteFrom(text, EscapeState.Start) == 2, text);
        foreach (var text in new[] { @"ab\u00e9", @"ab\uD83D\uDE00", @"ab\uDE00", @"ab\uZ", @"ab\xG", @"ab\" + CR, @"ab\" + LF + "   " })
            Assert.True(EscapeView.IncompleteFrom(text, EscapeState.Start) == text.Length, text);
        Assert.Equal(4, EscapeView.IncompleteFrom(@"ab\\", EscapeState.Start));
        Assert.Equal(4, EscapeView.IncompleteFrom(@"ab\\\", EscapeState.Start));
        Assert.Equal(0, EscapeView.IncompleteFrom("0", InEscape(@"\u0")));
    }

    [Fact]
    public void IncompleteFrom_HighSurrogateEscapeAtTheEnd_HeldFromIt() =>
        Assert.Equal([2, 2], new[] { EscapeView.IncompleteFrom(@"ab\uD83D", EscapeState.Start), EscapeView.IncompleteFrom(@"ab\U0000D83D", EscapeState.Start) });

    // -- Runs, HoldsEscape --

    [Fact]
    public void Runs_Rows()
    {
        List<(int Start, int End)> runs = [];
        EscapeView.Runs(@"a\" + LF + Spaces(5000) + "b", EscapeState.Start, runs);
        Assert.Equal([(1, 5003)], runs);

        runs.Clear();
        EscapeView.Runs(@"a\" + LF + Spaces(10) + @"\" + LF + Spaces(10) + "b", EscapeState.Start, runs);
        Assert.Equal([(1, 25)], runs);

        runs.Clear();
        EscapeView.Runs(@"a\" + LF + " " + @"b\" + LF + " c", EscapeState.Start, runs);
        Assert.Equal(2, runs.Count);
    }

    [Fact]
    public void HoldsEscape_Rows()
    {
        foreach (var text in new[] { @"x\n", @"\""", @"a\", @"\" + LF, @"\" + NEL })
            Assert.True(EscapeView.HoldsEscape(text), text);
        foreach (var text in new[] { "abc", @"C:\q", @"a\zb" })
            Assert.False(EscapeView.HoldsEscape(text), text);
    }

    // -- review r1 (GLM I1): a child's CR LF behind a PTY --

    [Fact]
    public void Decode_CrCrLfAfterTheBackslash_OneLineBreak() =>
        Spans(@"ab\" + CR + CR + LF + "  cd", "abcd", (0, 1), (1, 2), (8, 9), (9, 10));

    [Fact]
    public void Decode_CrCrLfEmptyLine_OneLineFeed() =>
        Spans(@"a\" + CR + CR + LF + CR + CR + LF + "b", "a\nb", (0, 1), (5, 6), (8, 9));

    [Fact]
    public void Decode_CrCrWithoutLf_StillAnEmptyLine() =>
        Spans(@"a\" + CR + CR + "b", "a\nb", (0, 1), (3, 4), (4, 5));

    [Fact]
    public void Decode_FromInRunAfterCr_CrLfIsTheSameBreak() =>
        SpansFrom(CR + LF + "b", InRun(true), "b", (2, 3));

    [Fact]
    public void IncompleteFrom_ACrAfterACrAtTheEnd_HeldFromIt()
    {
        Assert.Equal(4, EscapeView.IncompleteFrom(@"ab\" + CR + CR, EscapeState.Start));
        Assert.Equal(6, EscapeView.IncompleteFrom(@"ab\" + CR + CR + LF, EscapeState.Start));
    }
}
