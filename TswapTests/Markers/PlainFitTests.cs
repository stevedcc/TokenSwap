using System.Globalization;
using System.Numerics;
using System.Text.RegularExpressions;
using SecretLocator.Yaml;
using TswapCore;
using TswapCore.Fields;
using TswapCore.Markers;
using Xunit;

namespace TswapTests.Markers;

/// <summary>Brief T73 Task 3: FitsPlain (D9) and the plain-type field rule.</summary>
public class PlainFitTests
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
        Assert.True(PlainFit.FitsPlain(value, plainType) == fits, $"FitsPlain row {plainType} → {fits}");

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
