using TswapCore;
using TswapCore.Extract;
using TswapCore.Markers;
using TswapCore.Yaml;
using Xunit;
using YamlDotNet.Core;
using YTokens = YamlDotNet.Core.Tokens;

namespace TswapTests.Markers;

/// <summary>
/// Brief T73 Task 1 (#171): <see cref="MarkerYaml.Read"/> over T72's layer (D5). Values are compared, never printed.
/// </summary>
public class MarkerYamlTests
{
    internal static string NotValid(int line, int column) =>
        $"Line {line}, column {column}: the file isn't valid YAML, so its marker words can't be filled; nothing was filled.";

    internal const string NotValidUnpositioned = "The file isn't valid YAML, so its marker words can't be filled; nothing was filled.";

    internal static string TooDeep(int line, int column) =>
        $"Line {line}, column {column}: the file nests deeper than 64 levels; nothing was filled.";

    internal const string Incomplete =
        "The file's YAML couldn't be read completely, so its marker words can't be filled; nothing was filled.";

    private static IReadOnlyList<YamlNode> Scalars(YamlStructure d) => d.Nodes.Where(n => n.Kind is YamlNodeKind.Scalar).ToList();

    private static TswapException Refused(string text) => Assert.Throws<TswapException>(() => MarkerYaml.Read(text));

    [Fact]
    public void Marker_Spans()
    {
        var d = MarkerYaml.Read("pin: \"\"  # tswap: pin:plain\n");
        var s = Scalars(d);
        Assert.Equal(2, s.Count);
        var mapping = d.Nodes.ToList().FindIndex(n => n.Kind is YamlNodeKind.MappingStart);
        Assert.True(mapping >= 0);
        Assert.Equal((0, 3, 1, mapping), (s[0].Start, s[0].End, s[0].Line, s[0].Parent));
        Assert.Equal((5, 7, 1, mapping), (s[1].Start, s[1].End, s[1].Line, s[1].Parent));
        var value = s[1];
        Assert.Equal(ScannedStyle.DoubleQuoted, value.Style);
        Assert.True(value.Value == "", "the placeholder is empty");
        Assert.Equal(-1, d.Nodes[mapping].Parent);
        Assert.Equal([new YamlStructureComment(9, 27, 1, true)], d.Comments);
    }

    [Fact]
    public void Crlf_Spans()
    {
        var d = MarkerYaml.Read("pin: \"\"  # tswap: pin:plain\r\nx: y\r\n");
        var s = Scalars(d);
        Assert.Equal(4, s.Count);
        Assert.Equal((0, 3, 1), (s[0].Start, s[0].End, s[0].Line));
        Assert.Equal((5, 7, 1), (s[1].Start, s[1].End, s[1].Line));
        Assert.Equal((29, 30, 2), (s[2].Start, s[2].End, s[2].Line));
        Assert.Equal([new YamlStructureComment(9, 27, 1, true)], d.Comments);
    }

    [Fact]
    public void Anchored_Value_IsItsToken()
    {
        var s = Scalars(MarkerYaml.Read("base: &x s3cr3t\n"));
        Assert.Equal((9, 15), (s[1].Start, s[1].End));
    }

    [Fact]
    public void Bom_ShiftsEverySpan()
    {
        var d = MarkerYaml.Read("\uFEFFpin: \"\"  # tswap: pin\n");
        var s = Scalars(d);
        Assert.Equal((1, 4), (s[0].Start, s[0].End));
        Assert.Equal((6, 8), (s[1].Start, s[1].End));
        Assert.Equal([new YamlStructureComment(10, 22, 1, true)], d.Comments);
    }

    [Fact]
    public void SilentDrop_CommentIsRead()
    {
        var d = MarkerYaml.Read("q: {x: &a v # c\n}\n");
        var c = Assert.Single(d.Comments);
        Assert.Equal((12, 15, 1), (c.Start, c.End, c.Line));
    }

    [Fact]
    public void NoSpaceBeforeHash_IsNotValid()
    {
        var e = Refused("pin: \"\"# tswap: x\n");
        Assert.Equal(NotValid(1, 8), e.Message);
        Assert.Null(e.InnerException);
    }

    [Fact]
    public void Depth64_IsRead_65_IsTooDeep()
    {
        MarkerYaml.Read(new string('[', 64) + new string(']', 64));
        var e = Refused(new string('[', 65) + new string(']', 65));
        Assert.Equal(TooDeep(1, 65), e.Message);
        Assert.Null(e.InnerException);
    }

    /// <summary>The pair that nests too deep has no position of its own (`[a: b]`), so the refusal names none.</summary>
    [Fact]
    public void AnImplicitPairPastTheDepth_IsTooDeep_WithoutAPosition() =>
        Assert.Equal("The file nests deeper than 64 levels; nothing was filled.",
            Refused(new string('[', 64) + "a: b" + new string(']', 64)).Message);

    [Fact]
    public void ValidUtf16_LoneSurrogate_IsRead()
    {
        foreach (var text in new[] { "o: \"a\uD800b\"\n", "o: 'a\uD800b'\n" })
        {
            var s = Scalars(MarkerYaml.Read(text));
            Assert.True(s[1].Value == "a\uD800b", "the value is the three code units");
            Assert.Equal((3, 8), (s[1].Start, s[1].End));
        }
    }

    [Fact]
    public void KeyBeforeTheComment_IsAKey()
    {
        var d = MarkerYaml.Read("? \"\"  # tswap: pin:plain\n: x\n");
        var comment = Assert.Single(d.Comments);
        var before = Scalars(d).Where(n => n.End <= comment.Start).MaxBy(n => n.End)!;
        Assert.True(before.IsKey, "the scalar before the comment is a key");
    }

    [Fact]
    public void EmptyWithProperty_SitsWhereThePropertyEnds()
    {
        var s = Scalars(MarkerYaml.Read("key: &a\nnext: x\n"));
        Assert.Equal((7, 7), (s[1].Start, s[1].End));
    }

    [Fact]
    public void DocumentStartOnly_IsClampedToTheText()
    {
        var s = Assert.Single(Scalars(MarkerYaml.Read("---\n")));
        Assert.Equal((4, 4), (s.Start, s.End));
    }

    public static TheoryData<string> EvilNames()
    {
        var data = new TheoryData<string>();
        foreach (var c in EvilValues.Cases.Where(c => c.Value.Length >= 8))
            data.Add(c.Name);
        return data;
    }

    /// <summary>
    /// The value sits where the scanner fails (an unterminated double-quoted scalar). The expected position is the one
    /// T72's reader reports for the same text (the same rule, YamlSource.ParseFailure).
    /// </summary>
    [Theory]
    [MemberData(nameof(EvilNames))]
    public void InvalidDocument_NamesNoValue(string caseName)
    {
        var value = EvilValues.Get(caseName).Value;
        var text = "pw: \"" + value + "\n";
        var oracle = YamlScalarReader.Read(text).Failure;
        Assert.True(oracle is { Reason: "parse-error" }, $"case {caseName}: the text is not valid YAML");
        var e = Refused(text);
        var expected = oracle!.Line is { } l && oracle.Column is { } c ? NotValid(l, c) : NotValidUnpositioned;
        Assert.True(e.Message == expected, $"case {caseName}: the exact not-valid text");
        Assert.Null(e.InnerException);
        foreach (var v in Redaction.Variants(value))
            Assert.False(e.Message.Contains(v, StringComparison.Ordinal), $"case {caseName}: no form of the value");
    }
}

/// <summary>Brief T73 Task 1: the comment pass failing, through <see cref="YamlSource.CommentScannerForTests"/>.</summary>
[Collection(StaticSeamCollection.Name)]
public class MarkerYamlSeamTests
{
    private sealed class Throwing : IScanner
    {
        public Mark CurrentPosition => Mark.Empty;
        public YTokens.Token? Current => null;
        public bool MoveNext() => throw new InvalidOperationException("MARKER-SCAN");
        public bool MoveNextWithoutConsuming() => MoveNext();
        public void ConsumeCurrent() { }
    }

    [Fact]
    public void CommentPassFails_IsAnIncompleteRead()
    {
        YamlSource.CommentScannerForTests = _ => new Throwing();
        try
        {
            var e = Assert.Throws<TswapException>(() => MarkerYaml.Read("pin: \"\"  # tswap: pin:plain\n"));
            Assert.Equal(MarkerYamlTests.Incomplete, e.Message);
            Assert.Null(e.InnerException);
        }
        finally
        {
            YamlSource.CommentScannerForTests = null;
        }
    }
}
