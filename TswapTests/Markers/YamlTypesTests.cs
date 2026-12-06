using System.Globalization;
using System.Numerics;
using System.Text.RegularExpressions;
using TswapCore;
using TswapCore.Fields;
using TswapCore.Markers;
using TswapCore.Yaml;
using Xunit;
using YamlDotNet.Core;
using YEvents = YamlDotNet.Core.Events;

namespace TswapTests.Markers;

/// <summary>
/// Brief T73 Task 3 (#171): D9's resolvers, generated from the specs' examples (<see cref="YamlSpecExamples"/>).
/// </summary>
public class YamlTypesSpecTests
{
    /// <summary>A plain scalar of an example: its value, whether it is a key, and the top-level key it is under.</summary>
    internal sealed record Plain(string Value, bool IsKey, string? TopKey);

    /// <summary>Every plain scalar of <paramref name="text"/>, in order, through T72's YamlSource.Open.</summary>
    internal static List<Plain> PlainScalars(string text)
    {
        var parser = YamlSource.Open(text, out _);
        var result = new List<Plain>();
        var depth = 0;
        string? topKey = null;
        var expectTopKey = false;
        while (parser.MoveNext())
        {
            switch (parser.Current)
            {
                case YEvents.MappingStart:
                    depth++;
                    if (depth == 1) expectTopKey = true;
                    else if (depth == 2) expectTopKey = false;
                    break;
                case YEvents.SequenceStart:
                    depth++;
                    break;
                case YEvents.MappingEnd or YEvents.SequenceEnd:
                    depth--;
                    if (depth == 1) expectTopKey = true;
                    break;
                case YEvents.Scalar s:
                    if (depth == 1 && expectTopKey && s.IsKey) topKey = s.Value;
                    if (s.Style == ScalarStyle.Plain) result.Add(new Plain(s.Value, s.IsKey, topKey));
                    if (depth == 1 && s.IsKey) expectTopKey = false;
                    else if (depth == 1 && !s.IsKey) expectTopKey = true;
                    break;
            }
        }
        return result;
    }

    private static List<string> Values(string text) => PlainScalars(text).Where(p => !p.IsKey).Select(p => p.Value).ToList();

    /// <summary>The number a 1.1 int reads as, by the alternative of the int page's regexp it matches.</summary>
    private static BigInteger Int11(string text)
    {
        var t = text.Replace("_", "");
        var negative = t.StartsWith('-');
        if (t[0] is '-' or '+') t = t[1..];
        BigInteger n;
        if (t.StartsWith("0b")) n = t[2..].Aggregate(BigInteger.Zero, (a, c) => a * 2 + (c - '0'));
        else if (t.StartsWith("0x")) n = BigInteger.Parse("0" + t[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        else if (t.Contains(':')) n = t.Split(':').Aggregate(BigInteger.Zero, (a, p) => a * 60 + BigInteger.Parse(p, CultureInfo.InvariantCulture));
        else if (t.Length > 1 && t[0] == '0') n = t[1..].Aggregate(BigInteger.Zero, (a, c) => a * 8 + (c - '0'));
        else n = BigInteger.Parse(t, CultureInfo.InvariantCulture);
        return negative ? -n : n;
    }

    /// <summary>The number a 1.2 int reads as (decimal, 0o octal, 0x hex).</summary>
    private static BigInteger Int12(string t) =>
        t.StartsWith("0o") ? t[2..].Aggregate(BigInteger.Zero, (a, c) => a * 8 + (c - '0'))
        : t.StartsWith("0x") ? BigInteger.Parse("0" + t[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture)
        : BigInteger.Parse(t, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);

    [Fact]
    public void IntPage_EveryValueIs11Int_685230()
    {
        var values = Values(YamlSpecExamples.Int);
        Assert.Equal(6, values.Count);
        foreach (var v in values)
        {
            Assert.Equal("int", YamlTypes.Resolve11(v));
            Assert.Equal(new BigInteger(685230), Int11(v));
        }
    }

    [Theory]
    [InlineData(nameof(YamlSpecExamples.Float), "float", 6)]
    [InlineData(nameof(YamlSpecExamples.Timestamp), "timestamp", 5)]
    [InlineData(nameof(YamlSpecExamples.Bool), "bool", 4)]
    public void TypePage_EveryValueIs11(string example, string type, int count)
    {
        var text = (string)typeof(YamlSpecExamples).GetField(example)!.GetValue(null)!;
        var values = Values(text);
        Assert.Equal(count, values.Count);
        foreach (var v in values)
            Assert.True(YamlTypes.Resolve11(v) == type, $"{example}: {v} is 1.1 {type}");
    }

    [Fact]
    public void NullPage_PerScalar()
    {
        // The plain scalars in example order; null: not asserted (the empty first document, and the mapping keys the
        // page's bullets don't name).
        string?[] expected =
        [
            null,                                 // the empty document
            null, "null", null, "null", null, "null", "null", "str", // empty, canonical, english; key ~ and 'null key'
            null, "null", "str", "null", "str", "null",              // sparse: ~, 2nd entry, empty, 4th entry, Null
        ];
        var scalars = PlainScalars(YamlSpecExamples.Null);
        Assert.Equal(expected.Length, scalars.Count);
        for (var i = 0; i < expected.Length; i++)
            if (expected[i] is { } type)
                Assert.True(YamlTypes.Resolve11(scalars[i].Value) == type, $"scalar {i} ({scalars[i].Value}) is 1.1 {type}");
    }

    /// <summary>The merge page: the keys whose value is an alias or a sequence of aliases are its &lt;&lt; keys; each is 1.1 merge.</summary>
    [Fact]
    public void MergePage_EveryMergeKeyIsMerge()
    {
        var parser = YamlSource.Open(YamlSpecExamples.Merge, out _);
        var events = new List<YEvents.ParsingEvent>();
        while (parser.MoveNext()) events.Add(parser.Current!);
        var keys = new List<string>();
        for (var i = 0; i + 1 < events.Count; i++)
            if (events[i] is YEvents.Scalar { IsKey: true, Style: ScalarStyle.Plain } k
                && events[i + 1] is YEvents.AnchorAlias or YEvents.SequenceStart)
                keys.Add(k.Value);
        Assert.Equal(3, keys.Count);
        Assert.All(keys, k => Assert.Equal("merge", YamlTypes.Resolve11(k)));
    }

    /// <summary>The value page: the first key of each mapping that is an entry of the second document's sequence is its = key.</summary>
    [Fact]
    public void ValuePage_EveryValueKeyIsValue()
    {
        var parser = YamlSource.Open(YamlSpecExamples.Value, out _);
        var events = new List<YEvents.ParsingEvent>();
        while (parser.MoveNext()) events.Add(parser.Current!);
        var keys = new List<string>();
        for (var i = 2; i < events.Count; i++)
            if (events[i] is YEvents.Scalar { IsKey: true, Style: ScalarStyle.Plain } k && events[i - 1] is YEvents.MappingStart
                && events[i - 2] is YEvents.SequenceStart or YEvents.MappingEnd
                && events.Take(i).Count(e => e is YEvents.DocumentStart) == 2)
                keys.Add(k.Value);
        Assert.Equal(2, keys.Count);
        Assert.All(keys, k => Assert.Equal("value", YamlTypes.Resolve11(k)));
    }

    [Fact]
    public void Core_Example10_9()
    {
        var values = PlainScalars(YamlSpecExamples.Core).Where(p => !p.IsKey).ToList();
        var byKey = values.GroupBy(p => p.TopKey!).ToDictionary(g => g.Key, g => g.Select(p => p.Value).ToList());
        Assert.False(byKey.ContainsKey("Not a null"));
        string[][] expected =
        [
            ["A null", "null"], ["Also a null", "null"], ["Booleans", "bool"], ["Integers", "int"], ["Floats", "float"],
            ["Also floats", "float"],
        ];
        foreach (var e in expected)
        {
            Assert.NotEmpty(byKey[e[0]]);
            Assert.All(byKey[e[0]], v => Assert.True(YamlTypes.Resolve12(v) == e[1], $"{e[0]}: {v} is 1.2 {e[1]}"));
        }
        Assert.Equal([0, 7, 58, -19], byKey["Integers"].Select(v => (int)Int12(v)));
        Assert.Equal((1, 1), (byKey["A null"].Count, byKey["Also a null"].Count));
        Assert.Equal(4, byKey["Booleans"].Count);
        Assert.Equal(5, byKey["Floats"].Count);
        Assert.Equal(4, byKey["Also floats"].Count);
    }

    [Theory]
    [InlineData("0o17", "int/str")]
    [InlineData("0b101", "str/int")]
    [InlineData("1:30", "str/int")]
    [InlineData("08", "int/str")]
    [InlineData("~", "null/null")]
    [InlineData("y", "str/bool")]
    [InlineData("on", "str/bool")]
    [InlineData(".inf", "float/float")]
    [InlineData("1e5", "float/str")]
    [InlineData("1_000", "str/int")]
    [InlineData("2001-12-14", "str/timestamp")]
    [InlineData("1.5", "float/float")]
    [InlineData("1_0.5", "str/float")]
    [InlineData("2001-1-1", "str/timestamp")]
    [InlineData("1234", "int/int")]
    [InlineData("1234\n", "str/str")]
    [InlineData("", "null/null")]
    [InlineData("<<", "str/merge")]
    [InlineData("=", "str/value")]
    public void DesignList(string value, string pair) => Assert.Equal(pair, YamlTypes.PlainTypeOf(value));

    // The pages' own patterns, unwidened (float.html, timestamp.html "Regexp"), anchored.
    private static readonly Regex PageFloat = new(@"\A(?:[-+]?([0-9][0-9_]*)?\.[0-9.]*([eE][-+][0-9]+)?)\z");
    private static readonly Regex PageDate = new(@"\A(?:[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9])\z");
    private static readonly Regex PageTimed = new(
        @"\A(?:[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?([Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]:[0-9][0-9](\.[0-9]*)?(([ \t]*)Z|[-+][0-9][0-9]?(:[0-9][0-9])?)?)\z");

    /// <summary>The three widenings, both ways: the brief's patterns read each as its page's type; the page's own don't match it.</summary>
    [Fact]
    public void Widenings_BothWays()
    {
        var exponent = Values(YamlSpecExamples.Float)[1];
        var spaced = Values(YamlSpecExamples.Timestamp)[2];
        const string shortDate = "2001-1-1";

        Assert.Equal("float", YamlTypes.Resolve11(exponent));
        Assert.Equal("timestamp", YamlTypes.Resolve11(spaced));
        Assert.Equal("timestamp", YamlTypes.Resolve11(shortDate));

        Assert.DoesNotMatch(PageFloat, exponent);
        Assert.DoesNotMatch(PageTimed, spaced);
        Assert.DoesNotMatch(PageDate, shortDate);
        Assert.DoesNotMatch(PageTimed, shortDate);
    }
}

/// <summary>Brief T73 Task 3: FitsPlain (D9) and the plain-type field rule.</summary>
public class YamlTypesFitsPlainTests
{
    public static TheoryData<string, string, bool> Rows()
    {
        var d = new TheoryData<string, string, bool>
        {
            { "1234", "int/int", true },
            { "1234", "str/str", false },
            { "0123", "int/int", false }, { "017", "int/int", false }, { "-0123", "int/int", false }, { "00", "int/int", false },
            { "0o17", "int/str", true },
            { "1_000", "str/int", true },
            { "1e5", "float/str", true },
            { "685.230_15e+03", "str/float", true },
            { "685.230_15e+03", "str/str", false },
            { "2001-12-14", "str/timestamp", true }, { "2001-1-1", "str/timestamp", true },
            { "2001-12-14 21:59:43.10 -5", "str/str", false }, { "2001-1-1", "str/str", false },
            { "1.5", "float/float", true },
            { "1_0.5", "str/float", true },
            { "0b101", "str/int", true }, { "1:30", "str/int", true },
            { "aB3dE5gH", "str/str", true },
            { "1.2.3", "str/float", true },
            { "1.2.3", "str/str", false },
            { "-x", "str/str", false }, { "a #b", "str/str", false }, { "a\u00A0#b", "str/str", false },
            { "1234\n", "int/int", false },
        };
        foreach (var pair in new[] { "int/int", "int/str", "str/int", "str/str", "float/float", "str/timestamp" })
            d.Add("08", pair, false);
        foreach (var v in new[] { "1_0e5", "1_e5", "1.5_5e5", "1_0.5e5", "0_8", "08_", "1e5_5", "0X1A", "0x1p5", "1,000", "+inf", "+Infinity", "+nan" })
            d.Add(v, "str/str", false);
        foreach (var v in new[] { "5f4dcc3b5aa765d61d8327deb882cf99", "3abc1234", "x12345678" })
            d.Add(v, "str/str", true);
        foreach (var v in new[] { "yes", "~", "<<", "=" })
            foreach (var pair in new[] { "str/str", "int/int", "float/float", "str/int", "str/float", "str/timestamp", "int/str", "float/str" })
                d.Add(v, pair, false);
        return d;
    }

    [Theory]
    [MemberData(nameof(Rows))]
    public void FitsPlain(string value, string plainType, bool fits) =>
        Assert.True(YamlTypes.FitsPlain(value, plainType) == fits, $"FitsPlain row {plainType} → {fits}");

    /// <summary>The number-shaped values resolve str/str: refused by the number-shape rule, not by the resolvers.</summary>
    [Theory]
    [InlineData("1_0e5")] [InlineData("1_e5")] [InlineData("1.5_5e5")] [InlineData("1_0.5e5")] [InlineData("0_8")]
    [InlineData("08_")] [InlineData("1e5_5")] [InlineData("0X1A")] [InlineData("0x1p5")] [InlineData("1,000")]
    [InlineData("+inf")] [InlineData("+Infinity")] [InlineData("+nan")]
    public void NumberShaped_ResolveStrStr(string value)
    {
        Assert.Equal("str/str", YamlTypes.PlainTypeOf(value));
        Assert.True(YamlTypes.NumberShaped(value));
    }

    internal static string Refusal(string shown = "the value given") =>
        $"Refused field 'plain-type': {shown} is not a plain-type (use <1.2 type>/<1.1 type>, such as int/int or str/str; " +
        "the types are str, int and float, and timestamp in the YAML 1.1 part).";

    [Theory]
    [InlineData("int/int")]
    [InlineData("str/timestamp")]
    [InlineData("float/str")]
    [InlineData("int/float")]
    public void Field_Accepted(string value) => Assert.Null(FieldRules.Validate("plain-type", value));

    [Theory]
    [InlineData("timestamp/str")]
    [InlineData("null/null")]
    [InlineData("bool/str")]
    [InlineData("Int/int")]
    [InlineData("int")]
    [InlineData("int/int/x")]
    [InlineData("int/ int")]
    [InlineData("")]
    public void Field_Refused(string value) => Assert.Equal(Refusal(), FieldRules.Validate("plain-type", value));

    [Fact]
    public void Lookup_FieldValue()
    {
        ISecretLookup db = new SecretsDb(new Dictionary<string, Secret>
        {
            ["pin"] = new Secret("1234", TestTime.Fixed, TestTime.Fixed, null, null) { Fields = new Dictionary<string, string> { ["plain-type"] = "int/int" } },
            ["k"] = new Secret("x", TestTime.Fixed, TestTime.Fixed, null, null),
        });
        Assert.Equal("int/int", db.FieldValue("pin", "plain-type"));
        Assert.Null(db.FieldValue("k", "plain-type"));
        Assert.Null(db.FieldValue("missing", "plain-type"));
        ISecretLookup values = new TswapCore.Totp.CommandValues(db, new DateTimeOffset(TestTime.Fixed), "tswap", false);
        Assert.Equal("int/int", values.FieldValue("pin", "plain-type"));
    }
}
