using System.Reflection;
using System.Text;
using TswapCore.Extract;
using TswapCore.Yaml;
using Xunit;
using YamlDotNet.Core;
using YTokens = YamlDotNet.Core.Tokens;

namespace TswapTests.Extract;

/// <summary>
/// Brief T72 Task 2 (#171): <see cref="YamlScalarReader"/>, row by row (D3, D5). Values, slices, key texts and comment
/// texts are compared with <c>Assert.True(a == b, label)</c>, never printed (no parsed value in any failure text).
/// </summary>
public class YamlScalarReaderTests
{
    // ---- helpers shared with JsonScalarReaderTests and ReaderInvariantTests ----

    /// <summary>The key path as text: <c>a.b[0]</c>, complex keys <c>{complex}</c>, aliases <c>{alias}</c>, undecodable <c>{undecodable}</c>.</summary>
    internal static string PathText(KeyPath path)
    {
        var b = new StringBuilder();
        foreach (var s in path.Segments())
        {
            if (s.Text is { } t) b.Append(b.Length == 0 ? "" : ".").Append(t);
            else if (s.Index is { } i) b.Append('[').Append(i).Append(']');
            else if (s.Complex) b.Append(b.Length == 0 ? "" : ".").Append("{complex}");
            else if (s.Alias) b.Append(b.Length == 0 ? "" : ".").Append("{alias}");
            else if (s.Undecodable) b.Append(b.Length == 0 ? "" : ".").Append("{undecodable}");
        }
        return b.ToString();
    }

    internal static ReadResult ReadOk(string text)
    {
        var r = YamlScalarReader.Read(text);
        Assert.True(r.Failure is null, $"expected a read, got {r.Failure}");
        return r;
    }

    internal static IReadOnlyList<ScannedScalar> ValuesOf(ReadResult r) => r.Scalars.Where(s => !s.IsKey).ToList();

    internal static IReadOnlyList<ScannedScalar> KeysOf(ReadResult r) => r.Scalars.Where(s => s.IsKey).ToList();

    /// <summary>The one value scalar of <paramref name="r"/>.</summary>
    internal static ScannedScalar OneValue(ReadResult r)
    {
        var values = ValuesOf(r);
        Assert.True(values.Count == 1, $"expected one value scalar, found {values.Count}");
        return values[0];
    }

    /// <summary>Asserts without printing a value: the label names the field.</summary>
    internal static void Is(bool ok, string label) => Assert.True(ok, label);

    internal static void Text(string? actual, string? expected, string label) => Is(actual == expected, label);

    internal static void Slice(string text, ScannedScalar s, string expected, string label) =>
        Is(s.Start >= 0 && s.End <= text.Length && s.Start <= s.End && text[s.Start..s.End] == expected, $"{label}: slice {s}");

    internal static void Failure(ReadResult r, string reason, int? line, int? column)
    {
        Assert.Equal(new ReadFailure(reason, line, column), r.Failure);
        Assert.Empty(r.Scalars);
        Assert.Empty(r.Comments);
    }

    // ---- the inputs that parse (CommentsOnAndOff_GiveTheSameScalars reads them too) ----

    internal static readonly string LongKey = new('k', 1025);

    public static readonly IReadOnlyList<string> ParsingInputs =
    [
        "pw: s3cr3t-plain  # note\n", "pw: 'it''s s3cr3t'\n", "pw: \"a\\\"b\\\\cé\\n\"\n", "pw: \"a\n  b\"\nn: x\n",
        "pw: first\n  second line\nnext: x\n", "? pw\n: v\n", "- pw: v\n", "pw:\n  v\n", "pw:\n  - v\n", "pw: &a v\n",
        "pw: !!str 12345\n", "pw: !t v\n", "- &a !t >-\n  w\n", "base: &x s3cr3t\n", "db: {user: u, pw: s3cr3t}\n",
        "keys: [a1, \"b2\"]\n", "db: {user: u,\n  pw: s3cr3t,\n  x: y}\n", "--- v\n", "v", "key: |-\n  l1\n\nnext: x\n",
        "key: >+2\n    folded a\n  b\n\nnext: x\n", "k: |2 # c\n   x\nn: y\n", "base: &x s\ncopy: *x\n", "? [a, b]\n: v\n",
        "{a: &x v}\n", "--- &a v\n", "? a\n? b\n: c\n", "key:\n", "- \n", "key: &a\nnext: x\n", "pw: one\npw: two\n",
        "env:\n  - name: DB_PASSWORD\n    value: hunter2\n  - value: x\n    key: API_TOKEN\n  - value: y\n",
        "a: one\n---\nb: two\n...\n---\nc: three\n", "pw: s3cr3t\r\nlit: |\r\n  x\r\n  y\r\nend: z\r\n",
        "a: 1\u0085b: 2\n", "a: 1\u2028b: 2\n", "a: 1\u2029b: 2\n", new string('[', 64) + new string(']', 64), "", "---\n",
        "? a\n", "{[a]: v}\n", "env: [{name: DB_PASSWORD, value: x}]\n", "%YAML 1.2\n---\na: b\n", "a: {}\nb: []\n",
    ];

    // ---- the table ----

    [Fact]
    public void PlainValue_AndItsComment()
    {
        const string text = "pw: s3cr3t-plain  # note\n";
        var r = ReadOk(text);
        var v = OneValue(r);
        Slice(text, v, "s3cr3t-plain", "value");
        Assert.Equal((ScalarPosition.KeyLine, 1, 5, ScannedStyle.Plain), (v.Position, v.Line, v.Column, v.Style!.Value));
        Text(PathText(v.Path), "pw", "path");
        Text(v.Value, "s3cr3t-plain", "value");
        var c = Assert.Single(r.Comments);
        Assert.Equal((18, 24, 1, 19), (c.Start, c.End, c.Line, c.Column));
        Text(c.Text, "note", "comment text");
        var k = Assert.Single(KeysOf(r));
        Is(k.Path.Depth == 0 && k.Value == "pw" && k.Position == ScalarPosition.KeyLine, $"key {k}");
    }

    [Fact]
    public void QuotedValues()
    {
        const string single = "pw: 'it''s s3cr3t'\n";
        var s = OneValue(ReadOk(single));
        Slice(single, s, "'it''s s3cr3t'", "single");
        Text(s.Value, "it's s3cr3t", "single value");
        Assert.Equal((ScalarPosition.KeyLine, ScannedStyle.SingleQuoted), (s.Position, s.Style!.Value));

        const string dbl = "pw: \"a\\\"b\\\\cé\\n\"\n";
        var d = OneValue(ReadOk(dbl));
        Slice(dbl, d, dbl[4..^1], "double");
        Text(d.Value, "a\"b\\cé\n", "double value");
        Assert.Equal((ScalarPosition.KeyLine, ScannedStyle.DoubleQuoted), (d.Position, d.Style!.Value));
    }

    [Theory]
    [InlineData("pw: \"a\n  b\"\nn: x\n", "a b")]
    [InlineData("pw: first\n  second line\nnext: x\n", "first second line")]
    public void MultiLineValues_AreKeyLine(string text, string expected)
    {
        var v = ValuesOf(ReadOk(text))[0];
        Assert.Equal(ScalarPosition.KeyLine, v.Position);
        Text(v.Value, expected, "value");
    }

    [Theory]
    [InlineData("? pw\n: v\n", "pw", ScalarPosition.KeyLine)]
    [InlineData("- pw: v\n", "[0].pw", ScalarPosition.KeyLine)]
    [InlineData("pw:\n  v\n", "pw", ScalarPosition.OwnLine)]
    [InlineData("pw:\n  - v\n", "pw[0]", ScalarPosition.SequenceEntry)]
    public void Positions_AndPaths(string text, string path, ScalarPosition position)
    {
        var v = OneValue(ReadOk(text));
        Assert.Equal(position, v.Position);
        Text(PathText(v.Path), path, "path");
        Slice(text, v, "v", "value");
    }

    [Theory]
    [InlineData("pw: &a v\n", 7, 8, "a", null)]
    [InlineData("pw: !!str 12345\n", 10, 15, null, "tag:yaml.org,2002:str")]
    [InlineData("pw: !t v\n", 7, 8, null, "!t")]
    [InlineData("- &a !t >-\n  w\n", 8, 15, "a", "!t")]
    [InlineData("base: &x s3cr3t\n", 9, 15, "x", null)]
    public void Properties_SliceStartsAtTheValue(string text, int start, int end, string? anchor, string? tag)
    {
        var v = OneValue(ReadOk(text));
        Assert.Equal((ScalarPosition.Properties, start, end), (v.Position, v.Start, v.End));
        Text(v.Anchor, anchor, "anchor");
        Text(v.Tag, tag, "tag");
    }

    [Theory]
    [InlineData("db: {user: u, pw: s3cr3t}\n", 2)]
    [InlineData("keys: [a1, \"b2\"]\n", 2)]
    [InlineData("db: {user: u,\n  pw: s3cr3t,\n  x: y}\n", 3)]
    public void FlowCollections_AreFlow(string text, int values)
    {
        var r = ReadOk(text);
        var vs = ValuesOf(r);
        Assert.Equal(values, vs.Count);
        Assert.All(vs, v => Assert.Equal(ScalarPosition.Flow, v.Position));
        // The flow collection's own keys are Flow too; the outer block key is KeyLine.
        Assert.All(KeysOf(r).Where(k => k.Path.Depth > 0), k => Assert.Equal(ScalarPosition.Flow, k.Position));
        if (text.StartsWith("keys", StringComparison.Ordinal))
            Is(PathText(vs[0].Path) == "keys[0]" && PathText(vs[1].Path) == "keys[1]", "sequence paths");
    }

    [Theory]
    [InlineData("--- v\n")]
    [InlineData("v")]
    public void DocumentRoot(string text)
    {
        var v = OneValue(ReadOk(text));
        Assert.Equal(ScalarPosition.DocumentRoot, v.Position);
        Is(v.Path.Depth == 0, "root path");
        Slice(text, v, "v", "value");
    }

    [Theory]
    [InlineData("key: |-\n  l1\n\nnext: x\n", 5, 14, ScannedStyle.Literal, "l1")]
    [InlineData("key: >+2\n    folded a\n  b\n\nnext: x\n", 5, 27, ScannedStyle.Folded, "  folded a\nb\n\n")]
    [InlineData("k: |2 # c\n   x\nn: y\n", 3, 15, ScannedStyle.Literal, " x\n")]
    public void Blocks_SpanThroughTheirTrailingLineBreaks(string text, int start, int end, ScannedStyle style, string? value)
    {
        var v = ValuesOf(ReadOk(text))[0];
        Assert.Equal((ScalarPosition.KeyLine, style, start, end), (v.Position, v.Style!.Value, v.Start, v.End));
        if (value is not null) Text(v.Value, value, "block value");
    }

    [Fact]
    public void Alias_GivesNoScalar()
    {
        var r = ReadOk("base: &x s\ncopy: *x\n");
        Assert.Single(ValuesOf(r));
        Assert.Equal(2, KeysOf(r).Count);
    }

    [Fact]
    public void ComplexKey()
    {
        var r = ReadOk("? [a, b]\n: v\n");
        var keys = KeysOf(r);
        Assert.Equal(2, keys.Count);
        Assert.All(keys, k => Is(k.Path.Depth == 0 && k.Position == ScalarPosition.Flow, $"complex key part {k}"));
        Is(keys[0].Value == "a" && keys[1].Value == "b", "complex key values");
        var v = OneValue(r);
        Assert.Equal(ScalarPosition.KeyLine, v.Position);
        Assert.Equal([new KeySegment(null, null, Complex: true)], v.Path.Segments());
    }

    [Theory]
    [InlineData("{a: &x v}\n", ScalarPosition.Flow)]
    [InlineData("--- &a v\n", ScalarPosition.Properties)]
    public void Precedence(string text, ScalarPosition position) => Assert.Equal(position, OneValue(ReadOk(text)).Position);

    [Fact]
    public void ExplicitKeys_WithoutAValue_GiveAnEmptyValue()
    {
        var r = ReadOk("? a\n? b\n: c\n");
        Assert.Equal(4, r.Scalars.Count);
        var s = r.Scalars;
        Is(s[0].IsKey && s[0].Value == "a", "a is a key");
        Is(!s[1].IsKey && s[1].Empty && s[1].Value == "" && s[1].Start == 4 && s[1].End == 4, $"empty value {s[1]}");
        Is(s[2].IsKey && s[2].Value == "b", "b is a key");
        Is(!s[3].IsKey && s[3].Value == "c" && !s[3].Empty, "c is a value");
    }

    [Theory]
    [InlineData("key:\n", 4, ScalarPosition.KeyLine, null)]
    [InlineData("- \n", 1, ScalarPosition.SequenceEntry, null)]
    [InlineData("key: &a\nnext: x\n", 7, ScalarPosition.Properties, "a")]
    public void EmptyValues(string text, int at, ScalarPosition position, string? anchor)
    {
        var v = ValuesOf(ReadOk(text))[0];
        Assert.Equal((true, at, at, position, ScannedStyle.Plain), (v.Empty, v.Start, v.End, v.Position, v.Style!.Value));
        Text(v.Value, "", "empty value");
        Text(v.Anchor, anchor, "anchor");
    }

    [Fact]
    public void DuplicateKeys_FlagTheirValues()
    {
        var r = ReadOk("pw: one\npw: two\n");
        Assert.All(ValuesOf(r), v => Assert.True(v.DuplicateKey));
        Assert.Equal(2, ValuesOf(r).Count);
        Assert.All(KeysOf(r), k => Assert.False(k.DuplicateKey));
    }

    [Fact]
    public void PairNames()
    {
        var r = ReadOk("env:\n  - name: DB_PASSWORD\n    value: hunter2\n  - value: x\n    key: API_TOKEN\n  - value: y\n");
        var values = ValuesOf(r);
        var hunter = values.Single(v => v.Value == "hunter2");
        var x = values.Single(v => v.Value == "x");
        var y = values.Single(v => v.Value == "y");
        Text(hunter.PairName, "DB_PASSWORD", "hunter2's pair name");
        Text(x.PairName, "API_TOKEN", "x's pair name");
        Text(y.PairName, null, "y has none");
        Text(values.Single(v => v.Value == "DB_PASSWORD").PairName, null, "the name itself has none");
    }

    [Fact]
    public void Documents_AreNumbered()
    {
        const string text = "a: one\n---\nb: two\n...\n---\nc: three\n";
        var values = ValuesOf(ReadOk(text));
        Assert.Equal([1, 2, 3], values.Select(v => v.Document));
        Assert.Equal((29, 34), (values[2].Start, values[2].End));
        Slice(text, values[2], "three", "c");
    }

    [Fact]
    public void Bom_IsStripped_AndCountedInIndicesOnly()
    {
        const string text = "\uFEFFpw: v\n";
        var r = ReadOk(text);
        var k = Assert.Single(KeysOf(r));
        Text(k.Value, "pw", "key without the BOM");
        Assert.Equal((1, 3, 1, 1), (k.Start, k.End, k.Line, k.Column));
        var v = OneValue(r);
        Assert.Equal((5, 6, 1, 5), (v.Start, v.End, v.Line, v.Column));
    }

    [Fact]
    public void Crlf()
    {
        const string text = "pw: s3cr3t\r\nlit: |\r\n  x\r\n  y\r\nend: z\r\n";
        var values = ValuesOf(ReadOk(text));
        Assert.Equal((4, 10), (values[0].Start, values[0].End));
        Assert.Equal((17, 30), (values[1].Start, values[1].End));
        Text(values[1].Value, "x\ny\n", "lit's value");
    }

    [Theory]
    [InlineData('\u0085', 2, 4)]
    [InlineData('\u2028', 2, 4)]
    [InlineData('\u2029', 2, 4)]
    public void UnicodeLineBreaks(char lineBreak, int line, int column)
    {
        var values = ValuesOf(ReadOk("a: 1" + lineBreak + "b: 2\n"));
        Assert.Equal(2, values.Count);
        Assert.Equal((line, column), (values[1].Line, values[1].Column));
        Assert.Equal((8, 9), (values[1].Start, values[1].End));
    }

    /// <summary>
    /// PR #516 review (GLM r1 M6): the 65th level is the implicit single-pair mapping of a flow sequence entry, which
    /// YamlDotNet builds without marks; too-deep without a position, not a misleading line 1, column 1.
    /// </summary>
    [Fact]
    public void TooDeep_AtAnImplicitFlowPair_HasNoPosition() =>
        Failure(YamlScalarReader.Read(new string('[', 64) + "a: b" + new string(']', 64)), "too-deep", null, null);

    [Fact]
    public void Depth64_IsRead_65_IsTooDeep()
    {
        ReadOk(new string('[', 64) + new string(']', 64));
        Failure(YamlScalarReader.Read(new string('[', 65) + new string(']', 65)), "too-deep", 1, 65);
    }

    [Theory]
    [InlineData("pw: \"abc", 1, 5)]
    [InlineData("a: b\n c: d: e", 2, 3)]
    [InlineData("a: \"\\qX\"", 1, 4)]
    [InlineData("pw: \"x\\uD800\"", 1, 5)]
    [InlineData("pw: \"\\uD800A\"\n", 1, 5)]
    [InlineData("pw: \"\\uDC00\"\n", 1, 5)]
    [InlineData("a: b\0c\n", 1, 6)]
    [InlineData("\"abc\n", 1, 1)]
    [InlineData("pin: x: y\n", 1, 7)]
    [InlineData("pw: s3cr3t  # note\nx: \"abc", 2, 4)]
    [InlineData("\uFEFFpin: x: y\n", 1, 7)]
    public void ParseErrors_WithAPosition(string text, int line, int column) =>
        Failure(YamlScalarReader.Read(text), "parse-error", line, column);

    [Theory]
    [InlineData("a:\n\tb: x\n")]
    [InlineData("pw: \"\\uD800\\u0041\"\n")]
    [InlineData("pw: \"\\uDC00\\uDC00\"\n")]
    [InlineData("}\n")]
    public void ParseErrors_WithoutAPosition(string text) => Failure(YamlScalarReader.Read(text), "parse-error", null, null);

    /// <summary>
    /// Found by Task 4's generator (2026-12-05), a YamlDotNet 18.1.0 parse with comments off (still so in 18.1.1): an anchored scalar value
    /// followed by another entry of a flow mapping is refused at the next key, though the YAML is valid. The reader
    /// fails closed (parse-error); the last entry, `{a: &amp;x v}`, parses (the Precedence row). A tripwire: when this
    /// row fails, YamlDotNet has fixed it, and ReaderShapes may stop putting anchored flow values last.
    /// </summary>
    [Fact]
    public void AnchoredFlowMappingValue_BeforeAnotherEntry_IsAParseError() =>
        Failure(YamlScalarReader.Read("{a: &x v, b: c}\n"), "parse-error", 1, 11);

    /// <summary>
    /// YamlDotNet/YamlDotNet#1158 (fixed in 18.1.1 by #1160): when the input's length is a multiple of the Scanner's
    /// 1,024-character block, 18.1.0 doesn't see the end of the input in time. A reserved directive ending at the end
    /// stalls the Scanner for about 2^32 steps (over a minute here, a Debug build) before it reads an empty stream, and a
    /// `...` followed by spaces at the end yields a spurious Error token, so that valid file is refused. Rows of exactly
    /// 1,024 and 2,048 characters; outcomes pinned on 18.1.1.
    /// </summary>
    [Theory]
    [InlineData("directive", 1024)]
    [InlineData("directive", 2048)]
    [InlineData("document-end", 1024)]
    [InlineData("document-end", 2048)]
    public void InputAtTheScannersBlockBoundary_IsReadPromptly(string shape, int length)
    {
        var text = shape == "directive"
            ? "%FOO " + new string('x', length - 5)
            : "a: " + new string('x', length - 3 - 6) + "\n...  ";
        Assert.Equal(length, text.Length);
        var r = ReadOk(text);
        Assert.Empty(r.Comments);
        if (shape == "directive")
        {
            Assert.Empty(r.Scalars);
            return;
        }
        var v = OneValue(r);
        Assert.Equal((3, length - 6, 1, 4, ScalarPosition.KeyLine), (v.Start, v.End, v.Line, v.Column, v.Position));
        Is(v.Value == new string('x', length - 9), "the value");
    }

    [Fact]
    public void LongKey_IsAParseErrorAtItsEnd() =>
        Failure(YamlScalarReader.Read(LongKey + ": v\n"), "parse-error", 1, 1026);

    [Fact]
    public void EmptyAndOddInputs()
    {
        var empty = ReadOk("");
        Assert.Empty(empty.Scalars);
        Assert.Empty(empty.Comments);

        var dashes = ReadOk("---\n");
        var root = Assert.Single(dashes.Scalars);
        Assert.Equal((true, ScalarPosition.DocumentRoot, 4, 4, 2, 2), (root.Empty, root.Position, root.Start, root.End, root.Line, root.Column));

        var r = ReadOk("? a\n");
        Is(r.Scalars.Count == 2 && r.Scalars[0].IsKey && r.Scalars[0].Value == "a", "a is a key");
        Is(r.Scalars[1] is { IsKey: false, Empty: true, Position: ScalarPosition.OwnLine }, $"its value {r.Scalars[1]}");
    }

    [Fact]
    public void ComplexFlowKey_Parses()
    {
        var r = ReadOk("{[a]: v}\n");
        var k = Assert.Single(KeysOf(r));
        Is(k.Value == "a" && k.Position == ScalarPosition.Flow, $"key {k}");
        Assert.Equal(ScalarPosition.Flow, OneValue(r).Position);
    }

    [Fact]
    public void FlowPairName()
    {
        var r = ReadOk("env: [{name: DB_PASSWORD, value: x}]\n");
        var x = ValuesOf(r).Single(v => v.Value == "x");
        Assert.Equal(ScalarPosition.Flow, x.Position);
        Text(x.PairName, "DB_PASSWORD", "pair name");
    }

    [Fact]
    public void Directive_AndEmptyCollections()
    {
        var b = OneValue(ReadOk("%YAML 1.2\n---\na: b\n"));
        Assert.Equal((3, 4), (b.Line, b.Column));
        var r = ReadOk("a: {}\nb: []\n");
        Assert.Equal(2, KeysOf(r).Count);
        Assert.Empty(ValuesOf(r));
    }

    [Fact]
    public void ScalarsAndComments_AreInSourceOrder_YamlHasNoJsonType()
    {
        foreach (var text in ParsingInputs)
        {
            var r = ReadOk(text);
            Is(r.Scalars.Zip(r.Scalars.Skip(1)).All(p => p.First.Start <= p.Second.Start), "scalars in source order");
            Is(r.Comments.Zip(r.Comments.Skip(1)).All(p => p.First.Start < p.Second.Start), "comments in source order");
            Assert.All(r.Scalars, s => Assert.Null(s.JsonType));
        }
    }

    // ---- comments (amendment 1: from the comment pass, after a successful parse) ----

    public static TheoryData<string> CommentRowNames() => Yaml.YamlSourceTests.CommentRowNames();

    [Theory]
    [MemberData(nameof(CommentRowNames))]
    public void CommentRows_ReadWithTheirScalarsAndComments(string name)
    {
        var row = Yaml.YamlSourceTests.CommentRows.Single(r => r.Name == name);
        var r = ReadOk(row.Text);
        Assert.Equal(row.Scalars, r.Scalars.Count);
        Assert.Equal(row.Comments.Length, r.Comments.Count);
        for (var i = 0; i < r.Comments.Count; i++)
        {
            var (a, e) = (r.Comments[i], row.Comments[i]);
            Is(a.Start == e.Start && a.End == e.End && a.Line == e.Line && a.Column == e.Column, $"{name}, comment {i}, position {a}");
            Text(a.Text, e.Text, $"{name}, comment {i}, text");
        }
    }

    [Fact]
    public void Bom_ShiftsCommentSpans()
    {
        var r = ReadOk("\uFEFFpw: v  # note\n");
        var c = Assert.Single(r.Comments);
        Assert.Equal((8, 14, 1, 8), (c.Start, c.End, c.Line, c.Column));
        Text(c.Text, "note", "comment text");
        var scanned = Assert.Single(YamlSource.ScanComments("pw: v  # note\n")!);
        Assert.Equal((7, 13), (scanned.Start, scanned.End));
    }

    // ---- no input text in a failure ----

    private static bool NoQuoteBreaker(string v) =>
        !v.Any(c => c is '"' or '\\' or '\n' or '\r' or '\u0085' or '\u2028' or '\u2029' || char.IsControl(c));

    public static TheoryData<string> FailureRows => new() { "unterminated", "bad-escape", "tab" };

    [Theory]
    [MemberData(nameof(FailureRows))]
    public void ReadFailure_HoldsNoInputText(string row)
    {
        var (filter, make, expected) = row switch
        {
            "unterminated" => ((Func<string, bool>)NoQuoteBreaker, (Func<string, string>)(v => "pw: \"" + v), new ReadFailure("parse-error", 1, 5)),
            "bad-escape" => (_ => true, v => "a: \"\\q" + v + "\"", new ReadFailure("parse-error", 1, 4)),
            _ => (_ => true, v => "a:\n\tb: " + v, new ReadFailure("parse-error", null, null)),
        };
        var admitted = EvilValues.Cases.Where(c => c.Value.Length >= 8 && filter(c.Value)).ToList();
        Assert.True(admitted.Count >= 15, $"{row}: only {admitted.Count} cases admitted");
        foreach (var c in admitted)
        {
            var r = YamlScalarReader.Read(make(c.Value));
            Assert.True(r.Failure == expected && r.Scalars.Count == 0 && r.Comments.Count == 0,
                $"{row}, {c.Name}: {r.Failure}, {r.Scalars.Count} scalars, {r.Comments.Count} comments");
        }
    }

    [Fact]
    public void ReadModel_CarriesNoExceptionOrBuffer()
    {
        Type[] forbidden = [typeof(byte[]), typeof(Memory<byte>), typeof(ReadOnlyMemory<byte>)];
        const BindingFlags all = BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;
        foreach (var type in new[] { typeof(ReadResult), typeof(ReadFailure), typeof(ScannedScalar), typeof(ScannedComment), typeof(KeyPath), typeof(KeySegment) })
        {
            var members = type.GetProperties(all).Select(p => (p.Name, Type: p.PropertyType))
                .Concat(type.GetFields(all).Select(f => (f.Name, Type: f.FieldType))).ToList();
            foreach (var (name, memberType) in members)
                Assert.False(typeof(Exception).IsAssignableFrom(memberType) || forbidden.Contains(memberType), $"{type.Name}.{name} is a {memberType}");
        }
        Assert.Equal(["Reason"], typeof(ReadFailure).GetProperties(all).Where(p => p.PropertyType == typeof(string)).Select(p => p.Name));
        Assert.DoesNotContain(typeof(ReadFailure).GetFields(all), f => f.FieldType == typeof(string) && !f.Name.Contains("<Reason>", StringComparison.Ordinal));
    }

    // ---- the layer and the model ----

    private sealed class OneTokenScanner(YTokens.Token token) : IScanner
    {
        public Mark CurrentPosition => token.Start;
        public YTokens.Token? Current => token;
        public bool MoveNext() => false;
        public bool MoveNextWithoutConsuming() => false;
        public void ConsumeCurrent() { }
    }

    [Fact]
    public void TryFindScalar_IgnoresATokenThatStartsBeforeTheEvent()
    {
        var scanner = new SpanRecordingScanner(new OneTokenScanner(
            new YTokens.Scalar("x", ScalarStyle.Plain, new Mark(2, 1, 3), new Mark(6, 1, 7))));
        Assert.NotNull(scanner.Current);
        Assert.False(scanner.TryFindScalar(4, 6, out _));
        Assert.True(scanner.TryFindScalar(2, 6, out var index));
        Assert.Equal(0, index);
    }

    [Fact]
    public void Model_ToString_PrintsNoValue()
    {
        const string marker = "MARKER-VALUE";
        var path = KeyPath.Root.Append(new KeySegment(marker, null)).Append(new KeySegment(null, 3));
        var scalar = new ScannedScalar(11, 22, 3, 4, 1, path, false, marker, false, ScannedStyle.Plain, marker, marker,
            ScalarPosition.KeyLine, false, marker, null);
        var comment = new ScannedComment(5, 9, 2, 7, marker);
        var segment = new KeySegment(marker, null);
        var yamlComment = new YamlComment(6, 10, 4, 2, marker, true);

        var failure = new ReadFailure(marker, 1, 2);

        var printed = new[] { scalar.ToString(), comment.ToString(), segment.ToString(), path.ToString(), yamlComment.ToString(), failure.ToString() };
        Assert.All(printed, p => Assert.DoesNotContain(marker, p, StringComparison.Ordinal));
        Assert.Contains("[11,22) line 3 column 4", printed[0], StringComparison.Ordinal);
        Assert.Contains("KeyLine", printed[0], StringComparison.Ordinal);
        Assert.Contains("[5,9) line 2 column 7", printed[1], StringComparison.Ordinal);
        Assert.Contains("text", printed[2], StringComparison.Ordinal);
        Assert.Contains("index 3", printed[3], StringComparison.Ordinal);
        Assert.Contains("[6,10) line 4 column 2", printed[4], StringComparison.Ordinal);
        Assert.Contains("unknown reason, line 1, column 2", printed[5], StringComparison.Ordinal);
        Assert.Contains("parse-error, line none", new ReadFailure("parse-error", null, null).ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void StyleMap_MapsEveryYamlDotNetStyleByName()
    {
        Assert.Equal(7, Enum.GetValues<ScalarStyle>().Length);
        Assert.Equal(ScannedStyle.Plain, YamlScalarReader.MapStyle(ScalarStyle.Any));
        Assert.Equal(ScannedStyle.Plain, YamlScalarReader.MapStyle(ScalarStyle.Plain));
        Assert.Equal(ScannedStyle.SingleQuoted, YamlScalarReader.MapStyle(ScalarStyle.SingleQuoted));
        Assert.Equal(ScannedStyle.DoubleQuoted, YamlScalarReader.MapStyle(ScalarStyle.DoubleQuoted));
        Assert.Equal(ScannedStyle.Literal, YamlScalarReader.MapStyle(ScalarStyle.Literal));
        Assert.Equal(ScannedStyle.Folded, YamlScalarReader.MapStyle(ScalarStyle.Folded));
        Assert.Equal(ScannedStyle.Plain, YamlScalarReader.MapStyle(ScalarStyle.ForcePlain));
    }
}

/// <summary>Brief T72 Task 2: a fault in tswap's own walking code is <c>internal-error</c>, and its message is not kept.</summary>
[Collection(StaticSeamCollection.Name)]
public class YamlScalarReaderSeamTests
{
    [Fact]
    public void Read_MapsAWalkerFaultToInternalError()
    {
        YamlScalarReader.WalkFaultForTests = () => throw new InvalidOperationException("SECRET-IN-MESSAGE");
        try
        {
            var r = YamlScalarReader.Read("pw: v\n");
            Assert.Equal(new ReadFailure("internal-error", null, null), r.Failure);
            Assert.Empty(r.Scalars);
            Assert.Empty(r.Comments);
            Assert.DoesNotContain("SECRET", r.Failure!.Reason, StringComparison.Ordinal);
        }
        finally
        {
            YamlScalarReader.WalkFaultForTests = null;
        }
    }
}
