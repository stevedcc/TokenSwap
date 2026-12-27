using SecretLocator.Yaml;
using Xunit;
using YamlDotNet.Core;
using YEvents = YamlDotNet.Core.Events;
using YTokens = YamlDotNet.Core.Tokens;

namespace SecretLocator.Tests.Yaml;

/// <summary>
/// Brief T72 Task 2 (#171): the shared YAML layer (D3, A1-A3, amendment 1). Values and comment texts are compared,
/// never printed.
/// </summary>
public class YamlSourceTests
{
    internal const string Probe = "a: b # c\n# d\nk: |\n  x\n";
    internal const string SilentDrop = "q: {x: &a v # c\n}\n";

    /// <summary>
    /// A second silent drop, found by the implementer (2026-12-05, not in the brief's table of drops): in a file of
    /// comments only, a comments-on Parser gives the first comment and drops the second; ScanComments gives both.
    /// </summary>
    internal const string SecondSilentDrop = "# c1\n# c2\n";

    /// <summary>One expected comment: span and position in the scanned (BOM-free) text, its text, and IsInline (null: not pinned).</summary>
    internal sealed record Expected(int Start, int End, int Line, int Column, string Text, bool? Inline);

    /// <summary>A comment row: the input, how many scalars it reads, its comments, and whether a comments-on Parser fails on it.</summary>
    internal sealed record CommentRow(string Name, string Text, int Scalars, Expected[] Comments, bool CommentsOnFails);

    private static Expected E(int s, int e, int l, int c, string t, bool? inline) => new(s, e, l, c, t, inline);

    internal static readonly IReadOnlyList<CommentRow> CommentRows =
    [
        new("F1", "q: [x, y] # c7\n", 3, [E(10, 14, 1, 11, "c7", true)], true),
        new("F2", "q: [x]\n# c\nr: x\n", 4, [E(7, 10, 2, 1, "c", false)], true),
        new("F3", "- [a, b] # c\n", 2, [E(9, 12, 1, 10, "c", true)], true),
        new("F4", "q: [x]  # c\nr: y\n", 4, [E(8, 11, 1, 9, "c", true)], true),
        new("F5", "[a, b] # c\n", 2, [E(7, 10, 1, 8, "c", false)], true),
        new("F6", "q: [x, y]\n  # c\n", 3, [E(12, 15, 2, 3, "c", false)], true),
        new("F7", "q:\n  - [x] # c\n", 2, [E(11, 14, 2, 9, "c", true)], true),
        new("F8", "q: [[x], y] # c\n", 3, [E(12, 15, 1, 13, "c", true)], true),
        new("F9", "args: [\"--port\", \"80\"]  # the port\nimage: x\n", 5, [E(24, 34, 1, 25, "the port", true)], true),
        new("every-kind",
            "a: plain # c1\nb: 'single' # c2\nc: \"double\" # c3\nd: | # c4\n  lit\ne: > # c5\n  fold\nf: [x, y] # c6\ng: {x: y} # c7\n", 16,
            [E(9, 13, 1, 10, "c1", true), E(26, 30, 2, 13, "c2", true), E(43, 47, 3, 13, "c3", true), E(53, 57, 4, 6, "c4", true),
             E(69, 73, 6, 6, "c5", true), E(91, 95, 8, 11, "c6", true), E(106, 110, 9, 11, "c7", true)], true),
        new("leading", "# c\na: b\n", 2, [E(0, 3, 1, 1, "c", false)], false),
        new("only", "# only\n", 0, [E(0, 6, 1, 1, "only", false)], false),
        new("only-two", SecondSilentDrop, 0, [E(0, 4, 1, 1, "c1", false), E(5, 9, 2, 1, "c2", false)], false),
        new("between", "a: b\n# between\nc: d\n", 4, [E(5, 14, 2, 1, "between", false)], false),
        new("nested", "a:\n  # nested\n  b: c\n", 3, [E(5, 13, 2, 3, "nested", false)], false),
        new("after-block", "a: |\n  x\n# after block\nb: c\n", 4, [E(9, 22, 3, 1, "after block", false)], false),
        new("sequence", "- a # c1\n- b\n# c2\n- c\n", 3, [E(4, 8, 1, 5, "c1", true), E(13, 17, 3, 1, "c2", false)], false),
        new("document-start", "--- # c\na: b\n", 2, [E(4, 7, 1, 5, "c", true)], false),
        new("document-end", "a: b\n... # end\n--- # next\nc: d\n", 4, [E(9, 14, 2, 5, "end", false), E(19, 25, 3, 5, "next", true)], false),
        new("directive", "%YAML 1.2 # c\n---\na: b\n", 2, [E(10, 13, 1, 11, "c", false)], false),
        new("flow-sequence-lines", "q: [x,\n  # c\n  y] # d\n", 3, [E(9, 12, 2, 3, "c", false), E(18, 21, 3, 6, "d", true)], true),
        new("flow-mapping-lines", "q: {x: y, # c\n z: w}\n", 5, [E(10, 13, 1, 11, "c", true)], false),
        new("anchored", "a: &x v # c\n", 2, [E(8, 11, 1, 9, "c", true)], true),
        new("flow-mapping-value", "q: {x: y # c\n}\n", 3, [E(9, 12, 1, 10, "c", true)], true),
        new("silent-drop", SilentDrop, 3, [E(12, 15, 1, 13, "c", true)], false),
        new("no-final-break", "a: b # c", 2, [E(5, 8, 1, 6, "c", true)], false),
        new("crlf", "a: b # c\r\nd: e\n", 4, [E(5, 8, 1, 6, "c", true)], false),
        new("tab", "#\tc\n", 0, [E(0, 3, 1, 1, "\tc", null)], false),
    ];

    private sealed record Parsed(List<(string Value, ScalarStyle Style, string Tag, string Anchor, long Start, long End)> Scalars,
        List<(long Start, long End, string Value, bool Inline)> Comments);

    private static (string, ScalarStyle, string, string, long, long) Key(YEvents.Scalar s) =>
        (s.Value, s.Style, s.Tag.IsEmpty ? "" : s.Tag.Value, s.Anchor.IsEmpty ? "" : s.Anchor.Value, s.Start.Index, s.End.Index);

    /// <summary>Open's comments-off parse; throws what YamlDotNet throws.</summary>
    private static Parsed ParseOff(string text)
    {
        var parser = YamlSource.Open(text, out _);
        var scalars = new List<(string, ScalarStyle, string, string, long, long)>();
        while (parser.MoveNext())
            if (parser.Current is YEvents.Scalar s) scalars.Add(Key(s));
        return new Parsed(scalars, []);
    }

    /// <summary>A comments-on Parser built in the test only (product code never builds one); null when it throws.</summary>
    private static Parsed? ParseOn(string text)
    {
        var parser = new Parser(new Scanner(new StringReader(text), skipComments: false));
        var scalars = new List<(string, ScalarStyle, string, string, long, long)>();
        var comments = new List<(long, long, string, bool)>();
        try
        {
            while (parser.MoveNext())
            {
                if (parser.Current is YEvents.Scalar s) scalars.Add(Key(s));
                else if (parser.Current is YEvents.Comment c) comments.Add((c.Start.Index, c.End.Index, c.Value, c.IsInline));
            }
        }
        catch (SemanticErrorException)
        {
            return null;
        }
        return new Parsed(scalars, comments);
    }

    /// <summary>The brief's comparison inputs; `q: {x: y} # c` is the flow mapping that works either way (PR #516 review, GLM r1 M3).</summary>
    private static IEnumerable<string> ComparedInputs() =>
        YamlScalarReaderTests.ParsingInputs.Append(Probe).Append("q: {x: y} # c\n").Concat(CommentRows.Select(r => r.Text));

    [Fact]
    public void CommentsOnAndOff_GiveTheSameScalars()
    {
        int succeeded = 0, failed = 0, index = 0;
        foreach (var text in ComparedInputs())
        {
            var label = $"input {index++}";
            var off = ParseOff(text);
            var scan = YamlSource.ScanComments(text);
            Assert.True(scan is not null, $"{label}: ScanComments failed");
            var on = ParseOn(text);
            if (on is null)
            {
                failed++;
                continue;
            }
            succeeded++;
            Assert.True(off.Scalars.SequenceEqual(on.Scalars), $"{label}: the scalar events differ");
            var scanned = scan!.Select(c => ((long)c.Start, (long)c.End, c.Text, c.IsInline)).ToList();
            if (text == SilentDrop)
            {
                Assert.True(on.Comments.Count == 0 && scanned.Count == 1, $"{label}: the silent drop");
                continue;
            }
            if (text == SecondSilentDrop)
            {
                Assert.True(on.Comments.Count == 1 && scanned.Count == 2 && on.Comments[0] == scanned[0], $"{label}: the second silent drop");
                continue;
            }
            Assert.True(on.Comments.SequenceEqual(scanned), $"{label}: the comments differ");
        }
        Assert.True(succeeded > 0 && failed > 0,
            $"{succeeded} inputs parsed with comments on, {failed} failed; " + TripwireMessage);
        Assert.Equal(CommentRows.Count(r => r.CommentsOnFails), failed);
    }

    [Fact]
    public void Probe_GivesItsCommentsAndScalars()
    {
        var scan = YamlSource.ScanComments(Probe)!;
        Assert.Equal([(5, 8, true), (9, 12, false)], scan.Select(c => (c.Start, c.End, c.IsInline)));
        Assert.Equal([(0L, 1L), (3L, 4L), (13L, 14L), (16L, 22L)], ParseOff(Probe).Scalars.Select(s => (s.Start, s.End)));
    }

    private const string TripwireMessage =
        "YamlDotNet may have fixed YamlDotNet/YamlDotNet#1171: revisit the two-pass comment reading in YamlSource.ScanComments";

    [Theory]
    [InlineData("q: [x, y] # c7\n")]
    [InlineData("a: &x v # c\n")]
    [InlineData("q: {x: y # c\n}\n")]
    public void ParserWithComments_StillFails(string text) => Assert.True(ParseOn(text) is null, TripwireMessage);

    /// <summary>Both silent drops: the brief's (no comment, 3 scalars) and the comments-only file (one of two comments, no scalar).</summary>
    [Theory]
    [InlineData(SilentDrop, 0, 3)]
    [InlineData(SecondSilentDrop, 1, 0)]
    public void ParserWithComments_StillDropsAComment(string text, int comments, int scalars)
    {
        var on = ParseOn(text);
        Assert.True(on is not null && on.Comments.Count == comments && on.Scalars.Count == scalars, TripwireMessage);
        Assert.True(YamlSource.ScanComments(text)!.Count == comments + 1, "ScanComments finds the dropped comment");
    }

    public static TheoryData<string> CommentRowNames()
    {
        var data = new TheoryData<string>();
        foreach (var r in CommentRows) data.Add(r.Name);
        return data;
    }

    [Theory]
    [MemberData(nameof(CommentRowNames))]
    public void ScanComments_RecordsCommentTokens(string name)
    {
        var row = CommentRows.Single(r => r.Name == name);
        var scan = YamlSource.ScanComments(row.Text);
        Assert.True(scan is not null, $"{name}: ScanComments failed");
        Assert.Equal(row.Comments.Length, scan!.Count);
        for (var i = 0; i < scan.Count; i++)
        {
            var (a, e) = (scan[i], row.Comments[i]);
            Assert.True(a.Start == e.Start, $"{name}, comment {i}, start");
            Assert.True(a.End == e.End, $"{name}, comment {i}, end");
            Assert.True(a.Line == e.Line, $"{name}, comment {i}, line");
            Assert.True(a.Column == e.Column, $"{name}, comment {i}, column");
            Assert.True(a.Text == e.Text, $"{name}, comment {i}, text");
            Assert.True(e.Inline is null || a.IsInline == e.Inline, $"{name}, comment {i}, inline");
        }
    }

    [Fact]
    public void MaxDepth_Is64() => Assert.Equal(64, YamlSource.MaxDepth);

    [Fact]
    public void WithoutBom_StripsOneLeadingBom()
    {
        Assert.Equal(("a", 1), YamlSource.WithoutBom("\uFEFFa"));
        Assert.Equal(("\uFEFFa", 1), YamlSource.WithoutBom("\uFEFF\uFEFFa"));
        Assert.Equal(("a\uFEFF", 0), YamlSource.WithoutBom("a\uFEFF"));
        Assert.Equal(("", 0), YamlSource.WithoutBom(""));
    }

    [Fact]
    public void PinXY_EndsUnderTheParser()
    {
        var parser = YamlSource.Open("pin: x: y\n", out _);
        var moves = 0;
        var ex = Assert.Throws<SemanticErrorException>(() =>
        {
            while (moves < 1000 && parser.MoveNext()) moves++;
        });
        Assert.True(moves < 1000, "the bound of 1,000 moves was reached");
        Assert.Equal((1L, 7L), (ex.Start.Line, ex.Start.Column));

        Assert.Equal(new ReadFailure("parse-error", 1, 7), YamlScalarReader.Read("pin: x: y\n").Failure);
    }
}

/// <summary>Brief T72 Task 2: the comment pass's stops, driven through <see cref="YamlSource.CommentScannerForTests"/>.</summary>
[Collection(StaticSeamCollection.Name)]
public class YamlSourceSeamTests
{
    /// <summary>Counts MoveNext calls on the real scanner it wraps.</summary>
    private sealed class Counting(IScanner inner) : IScanner
    {
        public int Moves;
        public Mark CurrentPosition => inner.CurrentPosition;
        public YTokens.Token? Current => inner.Current;
        public bool MoveNext() { Moves++; return inner.MoveNext(); }
        public bool MoveNextWithoutConsuming() => inner.MoveNextWithoutConsuming();
        public void ConsumeCurrent() => inner.ConsumeCurrent();
    }

    /// <summary>
    /// A fake: yields <paramref name="token"/> until <paramref name="limit"/> moves, the last of them a StreamEnd token
    /// unless <paramref name="streamEnd"/> is false; throws MARKER-SCAN where told.
    /// </summary>
    private sealed class Fake(Func<YTokens.Token> token, long limit, int throwOnMove = 0, bool throwOnCurrent = false, bool streamEnd = true) : IScanner
    {
        public long Moves;
        public Mark CurrentPosition => Mark.Empty;
        public YTokens.Token? Current => throwOnCurrent ? throw new InvalidOperationException("MARKER-SCAN")
            : streamEnd && Moves == limit ? new YTokens.StreamEnd(Mark.Empty, Mark.Empty) : token();
        public bool MoveNext()
        {
            Moves++;
            if (Moves == throwOnMove) throw new InvalidOperationException("MARKER-SCAN");
            return Moves <= limit;
        }
        public bool MoveNextWithoutConsuming() => MoveNext();
        public void ConsumeCurrent() { }
    }

    private static YTokens.Token Comment() => new YTokens.Comment("c", true, new Mark(0, 1, 1), new Mark(3, 1, 4));
    private static YTokens.Token Error() => new YTokens.Error("e", new Mark(0, 1, 1), new Mark(1, 1, 2));

    private static T With<T>(Func<IScanner, IScanner> seam, Func<T> body)
    {
        YamlSource.CommentScannerForTests = seam;
        try
        {
            return body();
        }
        finally
        {
            YamlSource.CommentScannerForTests = null;
        }
    }

    [Theory]
    [InlineData("pw: \"abc", 1, 5)]
    [InlineData("pin: x: y\n", 1, 7)]
    [InlineData("too-deep", 1, 65)]
    [InlineData("a:\n\tb: x\n", null, null)]
    public void CommentPass_NeverRunsOnAFailedParse(string input, int? line, int? column)
    {
        var text = input == "too-deep" ? new string('[', 65) + new string(']', 65) : input;
        var built = 0;
        var r = With(s => { built++; return s; }, () => YamlScalarReader.Read(text));
        Assert.Equal(new ReadFailure(input == "too-deep" ? "too-deep" : "parse-error", line, column), r.Failure);
        Assert.Equal(0, built);
    }

    /// <summary>The comment pass throwing fails the structure read too, with nothing of the exception kept.</summary>
    [Fact]
    public void CommentPassThrows_TheStructureReadFails()
    {
        var read = With(_ => new Fake(Comment, 10, throwOnMove: 1), () => YamlStructure.Read("pin: \"\"  # c\n"));
        Assert.Equal(new ReadFailure(FailureReasons.InternalError, null, null), read.Failure);
        Assert.Empty(read.Nodes);
    }

    [Fact]
    public void CommentPass_RunsOnceOnAGoodParse()
    {
        var built = 0;
        var r = With(s => { built++; return s; }, () => YamlScalarReader.Read("a: b # c\n"));
        Assert.Null(r.Failure);
        Assert.Equal(1, built);
    }

    [Fact]
    public void ScanComments_StopsAtTheFirstErrorToken()
    {
        Counting? counting = null;
        var result = With(s => counting = new Counting(s), () => YamlSource.ScanComments("pin: x: y\n"));
        Assert.Null(result);
        Assert.True(counting!.Moves < 20, $"{counting.Moves} moves");
    }

    [Fact]
    public void ScanComments_StopsAtTheBound()
    {
        const string text = "a: b # c\n";
        var bound = 8L * text.Length + 64;
        Fake? fake = null;
        var result = With(_ => fake = new Fake(Comment, 8L * text.Length + 1000), () => YamlSource.ScanComments(text));
        Assert.Null(result);
        Assert.Equal(bound, fake!.Moves);
    }

    [Fact]
    public void ScanComments_IsCompleteOnlyAfterStreamEnd()
    {
        var ended = With(_ => new Fake(Comment, 3), () => YamlSource.ScanComments("a: b # c\n"));
        Assert.True(ended is { Count: 2 }, "two comments, then StreamEnd");
        Assert.Null(With(_ => new Fake(Comment, 3, streamEnd: false), () => YamlSource.ScanComments("a: b # c\n")));
    }

    public static TheoryData<string> Throwing => new() { "move", "current", "delegate" };

    private static Func<IScanner, IScanner> ThrowingSeam(string how) => how switch
    {
        "move" => _ => new Fake(Comment, 100, throwOnMove: 3),
        "current" => _ => new Fake(Comment, 100, throwOnCurrent: true),
        _ => _ => throw new InvalidOperationException("MARKER-SCAN"),
    };

    [Theory]
    [MemberData(nameof(Throwing))]
    public void ScanComments_ReturnsNullWhenTheScannerThrows(string how) =>
        Assert.Null(With(ThrowingSeam(how), () => YamlSource.ScanComments("a: b # c\n")));

    public static TheoryData<string> CommentPassFailures => new() { "move", "current", "error", "endless" };

    [Theory]
    [MemberData(nameof(CommentPassFailures))]
    public void Read_FailsWholeWhenTheCommentPassFails(string how)
    {
        Func<IScanner, IScanner> seam = how switch
        {
            "error" => _ => new Fake(Error, 100),
            "endless" => _ => new Fake(Comment, long.MaxValue),
            _ => ThrowingSeam(how),
        };
        var r = With(seam, () => YamlScalarReader.Read("a: b # c\n"));
        Assert.Equal(new ReadFailure("internal-error", null, null), r.Failure);
        Assert.Empty(r.Scalars);
        Assert.Empty(r.Comments);
        Assert.DoesNotContain("MARKER-SCAN", r.Failure!.Reason, StringComparison.Ordinal);
    }
}
