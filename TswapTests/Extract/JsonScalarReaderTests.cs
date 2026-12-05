using System.Text;
using System.Text.Json;
using TswapCore.Extract;
using Xunit;
using static TswapTests.Extract.YamlScalarReaderTests;

namespace TswapTests.Extract;

/// <summary>
/// Brief T72 Task 3 (#171): <see cref="JsonScalarReader"/>, row by row (D4, D5). Values, slices and key texts are
/// compared with <c>Assert.True(a == b, label)</c>, never printed.
/// </summary>
public class JsonScalarReaderTests
{
    private static readonly byte[] Bom = [0xEF, 0xBB, 0xBF];

    private static byte[] U(string s) => Encoding.UTF8.GetBytes(s);

    private static ReadResult Ok(byte[] bytes)
    {
        var r = JsonScalarReader.Read(bytes);
        Assert.True(r.Failure is null, $"expected a read, got {r.Failure}");
        return r;
    }

    private static ReadResult Ok(string json) => Ok(U(json));

    private static void SliceIs(byte[] bytes, ScannedScalar s, string expected, string label) =>
        Is(s.Start >= 0 && s.End <= bytes.Length && s.Start <= s.End && Encoding.UTF8.GetString(bytes[s.Start..s.End]) == expected,
            $"{label}: slice {s}");

    private static void JsonFailure(ReadResult r, int? line, int? column, string reason = "parse-error") => Failure(r, reason, line, column);

    [Fact]
    public void StringValue()
    {
        var r = Ok("{\"password\": \"s3cr3t\", \"n\": 1}");
        var v = ValuesOf(r)[0];
        Assert.Equal((13, 21, 1, 14), (v.Start, v.End, v.Line, v.Column));
        Text(v.Value, "s3cr3t", "value");
        Text(PathText(v.Path), "password", "path");
        Assert.Equal((ScalarPosition.Json, JsonTokenType.String, 1, false), (v.Position, v.JsonType!.Value, v.Document, v.Empty));
    }

    [Fact]
    public void EscapedString_SpansTheWholeToken()
    {
        var bytes = U("{\"pw\": \"a\\\"b\\\\cé\\n\\/😀\"}");
        var v = OneValue(Ok(bytes));
        SliceIs(bytes, v, "\"a\\\"b\\\\cé\\n\\/😀\"", "token");
        Text(v.Value, "a\"b\\cé\n/😀", "value");
    }

    [Fact]
    public void NonAscii_ColumnsCountUtf16()
    {
        var v = OneValue(Ok("{\"pw\": \"é😀x\"}"));
        Assert.Equal((7, 16, 8), (v.Start, v.End, v.Column));
    }

    [Fact]
    public void KeyPaths()
    {
        var r = Ok("{\"db\": {\"auth\": {\"password\": \"P-1\"}}, \"keys\": [\"k0\", {\"token\": \"t1\"}]}");
        Is(ValuesOf(r).Select(v => PathText(v.Path)).SequenceEqual(["db.auth.password", "keys[0]", "keys[1].token"]), "paths");
    }

    [Fact]
    public void PairName()
    {
        var r = Ok("{\"env\": [{\"name\": \"DB_PASSWORD\", \"value\": \"hunter2\"}]}");
        Text(ValuesOf(r).Single(v => v.Value == "hunter2").PairName, "DB_PASSWORD", "pair name");
        Text(ValuesOf(r).Single(v => v.Value == "DB_PASSWORD").PairName, null, "the name has none");
    }

    [Fact]
    public void CrlfPrettyPrinted()
    {
        var r = Ok("{\r\n  \"a\": \"x\",\r\n  \"bb\": 12,\r\n  \"c\": true\r\n}");
        Assert.Equal([(2, 3), (2, 8), (3, 3), (3, 9), (4, 3), (4, 8)], r.Scalars.Select(s => (s.Line, s.Column)));
    }

    [Fact]
    public void Bom_IsSkipped_AndCountedInOffsetsOnly()
    {
        var v = OneValue(Ok([.. Bom, .. U("{\"pw\": \"s3cr3t\"}")]));
        Assert.Equal((10, 18, 1, 8), (v.Start, v.End, v.Line, v.Column));
    }

    [Fact]
    public void Comments_AreCollected()
    {
        var r = Ok("// c\n{ /* x */ \"pw\": \"s3cr3t\", }");
        Assert.Equal(2, r.Comments.Count);
        Assert.Equal([(0, 4, 1, 1), (7, 14, 2, 3)], r.Comments.Select(c => (c.Start, c.End, c.Line, c.Column)));
        Text(r.Comments[0].Text, " c", "first comment");
        Text(r.Comments[1].Text, " x ", "second comment");
    }

    [Fact]
    public void InvalidUtf8InAString_IsNull() => Assert.Null(OneValue(Ok([.. U("{\"pw\": \""), 0xFF, .. U("\"}")])).Value);

    [Fact]
    public void PropertyName_IsAKeyScalar()
    {
        var r = Ok("{\"a\": 1}");
        var k = Assert.Single(KeysOf(r));
        Is(k is { IsKey: true, JsonType: JsonTokenType.PropertyName, Document: 1, Style: null, Tag: null, Anchor: null, Position: ScalarPosition.Json }
           && k.Path.Depth == 0 && k.Value == "a", $"key {k}");
        var v = OneValue(r);
        Is(v is { Style: null, Tag: null, Anchor: null, JsonType: JsonTokenType.Number } && v.Value == "1", $"value {v}");
    }

    [Fact]
    public void EscapedNames_AreComparedDecoded()
    {
        var r = Ok("{\"\\u0070w\": 1, \"a\\/b\": 2, \"pw\": 3}");
        Is(KeysOf(r).Select(k => k.Value).SequenceEqual(["pw", "a/b", "pw"]), "decoded names");
        Assert.Equal([true, false, true], ValuesOf(r).Select(v => v.DuplicateKey));
    }

    [Fact]
    public void Number_KeepsItsText() => Text(OneValue(Ok("{\"pin\": 1234}")).Value, "1234", "number");

    [Fact]
    public void LoneSurrogate_IsNull() => Assert.Null(OneValue(Ok("{\"pw\": \"x\\uD800\"}")).Value);

    [Fact]
    public void UndecodableName_IsAnUndecodableSegment()
    {
        var r = Ok("{\"\\uDC00\": \"v\"}");
        Assert.Null(Assert.Single(KeysOf(r)).Value);
        Assert.Equal([new KeySegment(null, null, Undecodable: true)], OneValue(r).Path.Segments());
    }

    [Fact]
    public void DuplicateKeys()
    {
        var values = ValuesOf(Ok("{\"pw\": \"one\", \"pw\": \"two\"}"));
        Assert.Equal(2, values.Count);
        Assert.All(values, v => Assert.True(v.DuplicateKey));
    }

    [Fact]
    public void RootValue()
    {
        var v = Assert.Single(Ok("\"ghp_x\"").Scalars);
        Is(v.Path.Depth == 0 && v.Value == "ghp_x" && !v.IsKey, $"root {v}");
    }

    [Fact]
    public void Depth64_IsRead_65_IsTooDeep()
    {
        Ok(new string('[', 64) + new string(']', 64));
        JsonFailure(JsonScalarReader.Read(U(new string('[', 65) + new string(']', 65))), 1, 65, "too-deep");
    }

    [Theory]
    [InlineData("{\"password\": s3cr3t}", 1, 14)]
    [InlineData("{\"a\": 1} {\"b\": 2}", 1, 10)]
    [InlineData("// c\n{\"a\": 1} {\"b\": 2}", 2, 10)]
    [InlineData("{\"a\": 1}\0", 1, 9)]
    [InlineData("{\"a\":\u0085 1}", 1, 6)]
    [InlineData("", 1, 1)]
    [InlineData("  \n", 2, 1)]
    [InlineData("{\"abc\": 1,\n  x}", 2, 3)]
    [InlineData("// a\u2028b\n1", 1, 1)]
    public void ParseErrors(string json, int line, int column) => JsonFailure(JsonScalarReader.Read(U(json)), line, column);

    [Fact]
    public void Bom_ParseError_IsNotCounted() => JsonFailure(JsonScalarReader.Read([.. Bom, .. U("{\"a\": 1} {\"b\": 2}")]), 1, 10);

    /// <summary>The 100,000-member one-line row: built as the brief says, its positions computed from what was built.</summary>
    private static (string Json, string Prefix) LongLine(string last)
    {
        var b = new StringBuilder("{");
        for (var i = 0; i < 100_000; i++)
        {
            if (i > 0) b.Append(", ");
            b.Append("\"k").Append(i).Append(i % 1000 == 0 ? "é" : "").Append("\": ");
            if (i < 99_999) b.Append('0');
            else
            {
                var prefix = b.ToString();
                b.Append(last).Append('}');
                return (b.ToString(), prefix);
            }
        }
        throw new InvalidOperationException("unreachable");
    }

    [Fact]
    public void LongLine_ColumnsCountUtf16PastSixteenBits()
    {
        var (json, prefix) = LongLine("\"é\"");
        Assert.Equal(1_288_988, prefix.Length);
        Assert.Equal(1_289_088, Encoding.UTF8.GetByteCount(prefix));
        var last = Ok(json).Scalars[^1];
        Assert.Equal((1_289_088, 1, prefix.Length + 1), (last.Start, last.Line, last.Column));
        Assert.Equal(1_288_989, last.Column);
    }

    [Fact]
    public void LongLine_FailureColumn()
    {
        var (json, prefix) = LongLine("tru#");
        Assert.Equal(1_289_091, Encoding.UTF8.GetByteCount(prefix) + 3);
        JsonFailure(JsonScalarReader.Read(U(json)), 1, prefix.Length + 4);
        Assert.Equal(1_288_992, prefix.Length + 4);
    }

    [Fact]
    public void Literals_KeepTheirType()
    {
        var values = ValuesOf(Ok("{\"a\": true, \"b\": null, \"c\": -1.5e3}"));
        Assert.Equal([JsonTokenType.True, JsonTokenType.Null, JsonTokenType.Number], values.Select(v => v.JsonType!.Value));
        Text(values[2].Value, "-1.5e3", "number text");
    }

    [Fact]
    public void CommentsOnly_AndBlockCommentsWithSeparators()
    {
        var only = Ok("// only\n");
        Assert.Empty(only.Scalars);
        Assert.Single(only.Comments);
        var block = Ok("/* a\u2028b */ 1");
        Text(OneValue(block).Value, "1", "value");
        Assert.Single(block.Comments);
    }

    [Fact]
    public void Order_AndYamlFields()
    {
        var r = Ok("// a\n{\"x\": [1, \"s\", {\"y\": null}]} // b");
        Is(r.Scalars.Zip(r.Scalars.Skip(1)).All(p => p.First.Start < p.Second.Start), "scalars in order");
        Is(r.Comments.Zip(r.Comments.Skip(1)).All(p => p.First.Start < p.Second.Start), "comments in order");
        Assert.All(r.Scalars, s => Assert.True(s is { Style: null, Tag: null, Anchor: null, Empty: false, Document: 1, Position: ScalarPosition.Json }));
    }

    // ---- no input text in a failure ----

    private static bool NoStringBreaker(string v) => !v.Any(c => c is '"' or '\\' || c < 0x20);

    public static TheoryData<string> FailureRows => new() { "tru#", "f#", "nul#", "#", "unterminated", "debug" };

    private static (Func<string, bool> Filter, Func<string, string> Make, Func<string, ReadFailure> Expected) Row(string row) => row switch
    {
        "tru#" => (_ => true, v => "{\"pw\": tru#" + v, _ => new ReadFailure("parse-error", 1, 11)),
        "f#" => (_ => true, v => "{\"pw\": f#" + v, _ => new ReadFailure("parse-error", 1, 9)),
        "nul#" => (_ => true, v => "{\"pw\": nul#" + v, _ => new ReadFailure("parse-error", 1, 11)),
        "#" => (_ => true, v => "{\"pw\": #" + v, _ => new ReadFailure("parse-error", 1, 8)),
        "unterminated" => (NoStringBreaker, v => "{\"pw\": \"12" + v, input => new ReadFailure("parse-error", 1, input.Length + 1)),
        _ => (NoStringBreaker, v => "{\"debug\": tru, \"password\": \"" + v + "\"}", _ => new ReadFailure("parse-error", 1, 14)),
    };

    [Theory]
    [MemberData(nameof(FailureRows))]
    public void ReadFailure_HoldsNoInputText(string row)
    {
        var (filter, make, expected) = Row(row);
        var admitted = EvilValues.Cases.Where(c => c.Value.Length >= 8 && filter(c.Value)).ToList();
        Assert.True(admitted.Count >= 15, $"{row}: only {admitted.Count} cases admitted");
        foreach (var c in admitted)
        {
            var input = make(c.Value);
            var r = JsonScalarReader.Read(U(input));
            Assert.True(r.Failure == expected(input) && r.Scalars.Count == 0 && r.Comments.Count == 0,
                $"{row}, {c.Name}: {r.Failure}, {r.Scalars.Count} scalars, {r.Comments.Count} comments");
        }
    }

    [Fact]
    public void Control_TheRawMessageHoldsTheValue()
    {
        var bytes = U("{\"debug\": tru, \"password\": \"" + EvilValues.OtherSecretValue + "\"}");
        var message = Assert.ThrowsAny<JsonException>(() =>
        {
            var reader = new Utf8JsonReader(bytes);
            while (reader.Read()) { }
        }).Message;
        Assert.True(message.Contains(EvilValues.OtherSecretValue, StringComparison.Ordinal), "the control: the raw message holds the value");
        Assert.Equal(new ReadFailure("parse-error", 1, 14), JsonScalarReader.Read(bytes).Failure);
    }
}

/// <summary>Brief T72 Task 3: a fault in the JSON reader's own walking code is <c>internal-error</c>, its message not kept.</summary>
[Collection(StaticSeamCollection.Name)]
public class JsonScalarReaderSeamTests
{
    [Fact]
    public void Read_MapsAWalkerFaultToInternalError()
    {
        JsonScalarReader.WalkFaultForTests = () => throw new InvalidOperationException("SECRET-IN-MESSAGE");
        try
        {
            var r = JsonScalarReader.Read("{\"pw\": \"v\"}"u8);
            Assert.Equal(new ReadFailure("internal-error", null, null), r.Failure);
            Assert.Empty(r.Scalars);
            Assert.Empty(r.Comments);
        }
        finally
        {
            JsonScalarReader.WalkFaultForTests = null;
        }
    }
}
