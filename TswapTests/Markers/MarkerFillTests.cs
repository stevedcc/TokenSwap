using TswapCore;
using TswapCore.Markers;
using Xunit;

namespace TswapTests.Markers;

/// <summary>
/// Brief T73 Task 4 (#171): the YAML engine (D4) and the JSON path (D3), through <see cref="Apply.ApplySecretsReporting"/>.
/// Values are compared with <c>Assert.True(a == b, label)</c>, never printed.
/// </summary>
public class MarkerFillTests
{
    // ---- the texts ----

    internal static string Plain(int line, string tail, string token, string plainType) =>
        $"Line {line}: '# tswap: {tail}': the value of '{token}' can't be written exactly as a plain YAML scalar of its plain-type ({plainType}) in both YAML 1.2 and 1.1, so nothing was filled. Drop ':plain' to fill it quoted ('single' always reads as a string), or store a value of that type.";

    internal static string Single(int line, string tail, string token) =>
        $"Line {line}: '# tswap: {tail}': the value of '{token}' can't be written exactly as a single-quoted YAML scalar (no line breaks, tabs or control characters), so nothing was filled. Drop ':single' to fill it double-quoted.";

    internal static string NoPlainType(int line, string tail, string name) =>
        $"Line {line}: '# tswap: {tail}': '{name}' has no plain-type field, so its value can't be written unquoted; nothing was filled. Set it with 'tswap field set {name} plain-type=…' (docs/commands.md, \"Marker words\").";

    internal static string UnreadablePlainType(int line, string tail, string name, string shown) =>
        $"Line {line}: '# tswap: {tail}': '{name}' has the field plain-type '{shown}', which tswap can't read, so its value can't be written unquoted; nothing was filled. Fix it with 'tswap field set {name} plain-type=…'.";

    internal static string Target(int line, string tail) =>
        $"Line {line}: '# tswap: {tail}' must follow an empty quoted value after 'key:' on its line (key: \"\"  # tswap: {tail}); nothing was filled.";

    internal static string Net(int line) =>
        $"Line {line}: '# tswap:' text that isn't a marker comment after a value (inside a value, a second marker in one comment, or a comment on its own line); nothing was filled.";

    internal static string JsonInYaml(int line, string tail) =>
        $"Line {line}: '# tswap: {tail}': ':json' marks a JSON file's marker; this file is read as YAML, so nothing was filled.";

    internal const string SizeText = "The file is larger than 4 MiB, too large for marker words; nothing was filled.";

    internal static string J1(string file, int? line) =>
        $"{file} isn't valid JSON{(line is { } l ? $" (line {l})" : "")}, so its markers can't be filled. Make it JSON, or give it an extension tswap fills line by line.";

    internal static string J2(string file, int? line) =>
        $"{file} nests deeper than 64 levels{(line is { } l ? $" (line {l})" : "")}, so its markers can't be filled.";

    internal static string J4(string tail, int line) =>
        $"'# tswap: {tail}' in a JSON file needs the json word: \"# tswap: {tail}:json\" (line {line}).";

    internal static string J5(string tail, int line) => $"'# tswap: {tail}' in a JSON file needs the json word (line {line}).";

    internal static string J6(string file) => $"{file}: this version of tswap doesn't fill JSON markers yet; nothing was filled.";

    // ---- the vault ----

    internal static Secret S(string value, string? plainType = null, string? previous = null, bool burned = false) =>
        new(value, TestTime.Fixed, TestTime.Fixed, burned ? TestTime.Fixed : null, burned ? "test" : null)
        {
            Fields = plainType is null ? null : new Dictionary<string, string> { ["plain-type"] = plainType },
            PreviousValue = previous,
        };

    internal static SecretsDb Db(params (string Name, Secret Secret)[] secrets) =>
        new(secrets.ToDictionary(s => s.Name, s => s.Secret)) { KeepsPreviousValues = true };

    private static SecretsDb Pin(string value, string? plainType = "int/int", string? previous = null) => Db(("pin", S(value, plainType, previous)));

    private static (string Content, string Warnings) Fill(string input, ISecretLookup db, string? fileName = null)
    {
        var warnings = new StringWriter();
        var content = Apply.ApplySecretsReporting(input, db, warnings, fileName).Content;
        return (content, warnings.ToString());
    }

    private static void Filled(string input, ISecretLookup db, string expected, string? fileName = null)
    {
        var (content, _) = Fill(input, db, fileName);
        Assert.True(content == expected, "the filled text");
    }

    /// <summary>A refusal: the exact message, nothing on the warnings writer, nothing returned.</summary>
    internal static void Refused(string input, ISecretLookup db, string expected, string? fileName = null)
    {
        var warnings = new StringWriter();
        var e = Assert.ThrowsAny<Exception>(() => Apply.ApplySecretsReporting(input, db, warnings, fileName));
        Assert.Equal(expected, e.Message);
        Assert.Equal("", warnings.ToString());
    }

    // ---- fills ----

    [Fact]
    public void Plain_Int() => Filled("pin: \"\"  # tswap: pin:plain\n", Pin("1234"), "pin: 1234  # tswap: pin:plain\n");

    [Fact]
    public void Plain_SingleQuotedPlaceholder_CrlfKept() =>
        Filled("pin: ''  # tswap: pin:plain\r\nx: y\r\n", Pin("1234"), "pin: 1234  # tswap: pin:plain\r\nx: y\r\n");

    [Fact]
    public void Single_Nested() =>
        Filled("a:\n  b: \"\"  # tswap: pin:single\n", Pin("it's #1: x", null), "a:\n  b: 'it''s #1: x'  # tswap: pin:single\n");

    [Theory]
    [InlineData("- k: \"\"  # tswap: pin:plain\n", "- k: abcDEF9x  # tswap: pin:plain\n")]
    [InlineData("\"a#b\": \"\"  # tswap: pin:plain\n", "\"a#b\": abcDEF9x  # tswap: pin:plain\n")]
    public void Plain_Str_Layouts(string input, string expected) => Filled(input, Pin("abcDEF9x", "str/str"), expected);

    [Fact]
    public void Plain_ExplicitKey() => Filled("? pin\n: \"\"  # tswap: pin:plain\n", Pin("1234"), "? pin\n: 1234  # tswap: pin:plain\n");

    [Fact]
    public void Plain_Previous() =>
        Filled("pin: \"\"  # tswap: pin:previous:plain\n", Pin("9999", previous: "4321"), "pin: 4321  # tswap: pin:previous:plain\n");

    [Fact]
    public void Plain_Previous_IsChecked() =>
        Refused("pin: \"\"  # tswap: pin:previous:plain\n", Pin("9999", previous: "0123"), Plain(1, "pin:previous:plain", "pin:previous", "int/int"));

    [Fact]
    public void Wordless_KeepsItsQuote() =>
        Filled("pin: \"\"  # tswap: pin:plain\no: ''  # tswap: o\n", Db(("pin", S("1234", "int/int")), ("o", S("a\"b"))),
            "pin: 1234  # tswap: pin:plain\no: 'a\"b'  # tswap: o\n");

    [Fact]
    public void Wordless_LoneSurrogate_FilledAsToday() =>
        Filled("pin: \"\"  # tswap: pin:plain\no: \"\"  # tswap: o\n", Db(("pin", S("1234", "int/int")), ("o", S("a\uD800b"))),
            "pin: 1234  # tswap: pin:plain\no: \"a\uD800b\"  # tswap: o\n");

    [Fact]
    public void Bom_Kept() => Filled("\uFEFFpin: \"\"  # tswap: pin:plain\n", Pin("1234"), "\uFEFFpin: 1234  # tswap: pin:plain\n");

    [Fact]
    public void YamlName_JsonInside_LineEngine() =>
        Filled("k: \"\"  # tswap: pin\n", Pin("s3cr3t", null), "k: \"s3cr3t\"  # tswap: pin\n", "x.json.yaml");

    [Fact]
    public void JsonName_NoMarker_Unchanged() => Filled("{\"k\": \"x\"}", Pin("1234"), "{\"k\": \"x\"}", "v.json");

    // ---- plain-type ----

    [Fact]
    public void NoPlainType_IsRefused() => Refused("pin: \"\"  # tswap: pin:plain\n", Pin("1234", null), NoPlainType(1, "pin:plain", "pin"));

    [Fact]
    public void UnreadablePlainType_IsRefused() =>
        Refused("pin: \"\"  # tswap: pin:plain\n", Pin("1234", "hex"), UnreadablePlainType(1, "pin:plain", "pin", "hex"));

    [Theory]
    [InlineData("0123", "int/int")]
    [InlineData("08", "int/str")]
    [InlineData("yes", "str/str")]
    [InlineData("~", "str/str")]
    [InlineData("685.230_15e+03", "str/str")]
    [InlineData("2001-1-1", "str/str")]
    [InlineData("1_0e5", "str/str")]
    [InlineData("0_8", "str/str")]
    public void Plain_WrongType(string value, string plainType) =>
        Refused("pin: \"\"  # tswap: pin:plain\n", Pin(value, plainType), Plain(1, "pin:plain", "pin", plainType));

    public static TheoryData<string> PlainHostile() => new()
    {
        "a #b", "a\t#b", "x: y", "ends:", " lead", "trail ", "-x", "?x", ":x", "#x", "&a", "*a", "!t", "|x", ">x", "'q", "\"q",
        "%x", "@x", "`x", ",x", "[x", "{x", "a\tb", "a\nb", "a\u2028b", "a\u0085b", "\uFEFFa", "",
    };

    [Theory]
    [MemberData(nameof(PlainHostile))]
    public void Plain_Hostile(string value) =>
        Refused("pin: \"\"  # tswap: pin:plain\n", Pin(value, "str/str"), Plain(1, "pin:plain", "pin", "str/str"));

    [Theory]
    [InlineData("a,b[c]{d}x")]
    [InlineData("\u00E9\U0001F600abcdefg")]
    [InlineData("x\u00A0yabcdef")]
    public void Plain_Friendly(string value) =>
        Filled("pin: \"\"  # tswap: pin:plain\n", Pin(value, "str/str"), "pin: " + value + "  # tswap: pin:plain\n");

    [Theory]
    [InlineData("a\nb")]
    [InlineData("a\tb")]
    [InlineData("a\u2028b")]
    [InlineData("a\u0007b")]
    public void Single_Hostile(string value) =>
        Refused("pin: \"\"  # tswap: pin:single\n", Pin(value, null), Single(1, "pin:single", "pin"));

    /// <summary>A lone surrogate, outside theory data (xUnit's serialisation of a test case can't carry one).</summary>
    [Fact]
    public void LoneSurrogate_PlainAndSingle()
    {
        Refused("pin: \"\"  # tswap: pin:single\n", Pin("a\uD800b", null), Single(1, "pin:single", "pin"));
        Refused("pin: \"\"  # tswap: pin:plain\n", Pin("a\uD800b", "str/str"), Plain(1, "pin:plain", "pin", "str/str"));
    }

    // ---- the target (D4.4) ----

    [Theory]
    [InlineData("pin:  # tswap: pin:plain\n")]
    [InlineData("pin: \"x\"  # tswap: pin:plain\n")]
    [InlineData("- \"\"  # tswap: pin:plain\n")]
    [InlineData("pin: &a \"\"  # tswap: pin:plain\n")]
    [InlineData("pin: !!str \"\"  # tswap: pin:plain\n")]
    [InlineData("{pin: \"\"  # tswap: pin:plain\n}\n")]
    [InlineData("pin:\n  \"\"  # tswap: pin:plain\n")]
    [InlineData("KEY=\"\"  # tswap: pin:plain\n")]
    [InlineData("[a, b]  # tswap: pin:plain\n")]
    [InlineData("? \"\"  # tswap: pin:plain\n: x\n")]
    public void Target_Refused(string input)
    {
        var line = input.StartsWith("pin:\n", StringComparison.Ordinal) ? 2 : 1;
        Refused(input, Pin("1234"), Target(line, "pin:plain"));
    }

    [Fact]
    public void NoSpaceBeforeHash_IsNotValidYaml() =>
        Refused("pin: \"\"# tswap: pin:plain\n", Pin("1234"), MarkerYamlTests.NotValid(1, 8));

    // ---- the safety net (D4.3) ----

    [Theory]
    [InlineData("pin: \"# tswap: x\"\nk: \"\"  # tswap: pin:plain\n", 1)]
    [InlineData("# tswap: pin:plain\n", 1)]
    [InlineData("k: \"\"  # note # tswap: pin:plain\n", 1)]
    [InlineData("k: \"\"  # tswap: pin:plain # tswap: o\n", 1)]
    [InlineData("k: |\n  # tswap: o\nj: \"\"  # tswap: pin:plain\n", 2)]
    public void SafetyNet(string input, int line) => Refused(input, Pin("1234"), Net(line));

    [Fact]
    public void Json_InYaml() => Refused("k: \"\"  # tswap: pin:json\n", Pin("1234"), JsonInYaml(1, "pin:json"));

    [Fact]
    public void Json_InYaml_BeforeTheSafetyNet() =>
        Refused("pin: \"# tswap: x\"\nk: \"\"  # tswap: pin:json\n", Pin("1234"), JsonInYaml(2, "pin:json"));

    [Fact]
    public void Missing_IsTodaysText() =>
        Refused("k: \"\"  # tswap: missing:plain\n", Pin("1234"), "Secret 'missing' not found (line 1)");

    [Fact]
    public void TooLarge()
    {
        var input = "k: \"\"  # tswap: pin:plain\n#" + new string('x', 4 * 1048576);
        Assert.True(input.Length > 4 * 1048576);
        Refused(input[..(4 * 1048576 + 1)], Pin("1234"), SizeText);
    }

    [Fact]
    public void Burned_Warns_OnlyWhenFilled()
    {
        var db = Db(("pin", S("1234", "int/int", burned: true)));
        var (content, warnings) = Fill("pin: \"\"  # tswap: pin:plain\n", db);
        Assert.True(content == "pin: 1234  # tswap: pin:plain\n", "filled");
        Assert.Equal("Warning: Secret 'pin' is burned (line 1) — applying anyway; rotate this secret after use" + Environment.NewLine, warnings);

        // The second marker is refused at its value (D4.5), after the burned marker's value was resolved.
        db.Secrets["bad"] = S("0123", "int/int");
        Refused("pin: \"\"  # tswap: pin:plain\nk: \"\"  # tswap: bad:plain\n", db, Plain(2, "bad:plain", "bad", "int/int"));
    }

    // ---- JSON (D3) ----

    [Theory]
    [InlineData("{\"k\": \"# tswap: pin:json:plain\"}", "v.json")]
    [InlineData("{\"k\": \"# tswap: pin:json:plain\"}", "V.JSONC")]
    [InlineData("{\"k\": \"# tswap: pin:previous:json\"}", "v.json")]
    [InlineData("{\"k\": \"use # tswap: pin:json\"}", "v.json")]
    [InlineData("{\"k\": \"x\" /* # tswap: pin:json */}", "v.jsonc")]
    [InlineData("{\"k\": \"# tswap: pin:json\"}", "x.json5")]
    [InlineData("{\"k\": \"# tswap: pin:json\"}", "x.ndjson")]
    [InlineData("{\"k\": \"# tswap: pin:json\"}", "x.json-seq")]
    public void Json_J6(string input, string file) => Refused(input, Pin("1234"), J6(file), file);

    [Fact]
    public void Json_Wordless_J4() => Refused("{\"k\": \"# tswap: pin\"}", Pin("1234"), J4("pin", 1), "v.json");

    [Fact]
    public void Json_Ndjson_J4() => Refused("{\"k\": \"# tswap: pin\"}", Pin("1234"), J4("pin", 1), "events.ndjson");

    [Fact]
    public void Json_Single_J5() => Refused("{\"k\": \"# tswap: pin:single\"}", Pin("1234"), J5("pin:single", 1), "v.json");

    [Fact]
    public void Json_Dotted() =>
        Refused("{\"k\": \"# tswap: db.username\"}", Pin("1234"),
            Validation.FieldTokenMessage("# tswap: db.username", "db") + " (line 1)", "v.json");

    [Fact]
    public void Json_Conflict_BeforeTheJsonWord() =>
        Refused("{\"k\": \"# tswap: pin:json:single\"}", Pin("1234"), MarkerSyntaxTests.Refusal("pin:json:single", 1, MarkerSyntaxTests.Conflict("json", "single")), "v.json");

    [Fact]
    public void Json_NoName() =>
        Refused("{\"k\": \"# tswap: :plain\"}", Pin("1234"), MarkerSyntaxTests.Refusal(":plain", 1, MarkerSyntaxTests.UnknownPart), "v.json");

    [Theory]
    [InlineData("{\"k\": \"\"  # tswap: pin}", "v.json", 1)]
    [InlineData("{\"k\": \"# tswap: pin:json\"", "v.json", 1)]
    [InlineData("{k: \"# tswap: pin:json\"}", "x.json5", 1)]
    [InlineData("k: \"\"  # tswap: pin\n", "values.json.tmpl", 1)]
    public void Json_J1(string input, string file, int line) => Refused(input, Pin("1234"), J1(file, line), file);

    [Fact]
    public void Json_Jsonl_TwoValues_J1()
    {
        var input = "{\"k\": \"# tswap: pin:json\"}\n{\"j\": 1}\n";
        var warnings = new StringWriter();
        var e = Assert.Throws<TswapException>(() => Apply.ApplySecretsReporting(input, Pin("1234"), warnings, "events.jsonl"));
        Assert.True(e.Message == J1("events.jsonl", 2) || e.Message == J1("events.jsonl", 1) || e.Message == J1("events.jsonl", null), "J1");
        Assert.Equal("", warnings.ToString());
    }

    [Fact]
    public void Json_TooDeep_J2() =>
        Refused(new string('[', 65) + "\"# tswap: pin:json\"" + new string(']', 65), Pin("1234"), J2("v.json", 1), "v.json");

    public static TheoryData<string> EvilNames() => MarkerYamlTests.EvilNames();

    [Theory]
    [MemberData(nameof(EvilNames))]
    public void Json_Invalid_NamesNoValue(string caseName)
    {
        var value = EvilValues.Get(caseName).Value;
        var input = "{\"k\": \"# tswap: pin:json\", \"v\": " + value + "}";
        var warnings = new StringWriter();
        var e = Assert.Throws<TswapException>(() => Apply.ApplySecretsReporting(input, Pin("1234"), warnings, "v.json"));
        Assert.True(e.Message.StartsWith("v.json isn't valid JSON", StringComparison.Ordinal), $"case {caseName}: J1");
        foreach (var v in Redaction.Variants(value))
            Assert.False(e.Message.Contains(v, StringComparison.Ordinal), $"case {caseName}: no form of the value");
    }
}
