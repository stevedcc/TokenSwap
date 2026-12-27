using System.Text;
using System.Text.Json;
using SecretLocator.Yaml;
using SecretLocator;
using TswapCore;
using TswapCore.Markers;
using Xunit;

namespace TswapTests.Markers;

/// <summary>
/// Brief B4a Task 1 (#171): the JSON fill engine (D2-D4), through <see cref="Apply.ApplySecretsReporting"/> unless a row
/// names <see cref="JsonMarkerFill"/>. Filled texts, values and refusal texts are compared with
/// <c>Assert.True(a == b, label)</c>, never printed. Every row is in-process text with explicit line endings.
/// </summary>
public class JsonMarkerFillTests
{
    // ---- the texts ----

    internal static string JK(int line, string tail) =>
        $"Line {line}: '# tswap: {tail}' is a JSON property name; a marker fills a value (\"key\": \"# tswap: {tail}\"), so nothing was filled.";

    internal static string JM(int line) =>
        $"Line {line}: '# tswap:' text in a JSON string or comment that isn't a whole marker string (\"key\": \"# tswap: NAME:json\"); nothing was filled.";

    internal static string JsonPlain(int line, string tail, string token, string plainType) =>
        $"Line {line}: '# tswap: {tail}': the value of '{token}' can't be written exactly as a JSON number of its plain-type ({plainType}), so nothing was filled. Drop ':plain' to fill it as a JSON string.";

    internal static string JsonString(int line, string tail, string token) =>
        $"Line {line}: '# tswap: {tail}': the value of '{token}' can't be written exactly as a JSON string, so nothing was filled.";

    internal static string J3(string file) => $"{file} couldn't be read as JSON, so its markers can't be filled.";

    // ---- the vault ----

    private const string Hunter = "hunter2";

    private static Secret S(string value, string? plainType = null, string? previous = null, bool burned = false) =>
        MarkerFillTests.S(value, plainType, previous, burned);

    private static SecretsDb Db(params (string Name, Secret Secret)[] secrets) => MarkerFillTests.Db(secrets);

    /// <summary>pw = hunter2 (no field), pin = 1234 with plain-type int/int.</summary>
    private static SecretsDb PwPin() => Db(("pw", S(Hunter)), ("pin", S("1234", "int/int")));

    // ---- helpers ----

    private static (string Content, IReadOnlyList<(string Name, string Raw, IReadOnlyList<string> WrittenForms)> Applied, string Warnings)
        Fill(string input, ISecretLookup db, string file = "v.json")
    {
        var warnings = new StringWriter();
        var (content, applied) = Apply.ApplySecretsReporting(input, db, warnings, file);
        return (content, applied, warnings.ToString());
    }

    private static void Filled(string row, string input, ISecretLookup db, string expected, string file = "v.json")
    {
        var (content, _, _) = Fill(input, db, file);
        Assert.True(content == expected, row);
    }

    /// <summary>A refusal: the exact message, nothing on the warnings writer.</summary>
    private static Exception Refused(string row, string input, ISecretLookup db, string expected, string file = "v.json")
    {
        var warnings = new StringWriter();
        var e = Assert.ThrowsAny<Exception>(() => Apply.ApplySecretsReporting(input, db, warnings, file));
        Assert.True(e.Message == expected, $"{row}: the refusal text");
        Assert.True(warnings.ToString().Length == 0, $"{row}: no warning");
        return e;
    }

    /// <summary>The value scalars (not property names) of a re-read of <paramref name="text"/>, which must read.</summary>
    private static IReadOnlyList<ScannedScalar> Values(string text)
    {
        var read = JsonScalarReader.Read(Encoding.UTF8.GetBytes(text));
        Assert.Null(read.Failure);
        return read.Scalars.Where(s => !s.IsKey).ToList();
    }

    private const string PwMarker = "{\"password\": \"# tswap: pw:json\"}";

    // ---- strings ----

    [Fact]
    public void String()
    {
        var (content, applied, warnings) = Fill(PwMarker, PwPin());
        Assert.True(content == "{\"password\": \"hunter2\"}", "String");
        Assert.Equal("", warnings);
        var row = Assert.Single(applied);
        Assert.True(row.Name == "pw" && row.Raw == Hunter && row.WrittenForms.SequenceEqual([Hunter]), "the reported row");
        var direct = JsonMarkerFill.Fill(PwMarker, PwPin(), TextWriter.Null, "v.json").Applied;
        Assert.True(direct.SequenceEqual([("pw", Hunter, Hunter)]), "Fill's row (pw, hunter2, hunter2)");
    }

    [Fact]
    public void String_Escapes()
    {
        const string value = "a\"b\\c\n\u0001\u001B/\u00E9\u2028";
        var (content, _, _) = Fill(PwMarker, Db(("pw", S(value))));
        Assert.True(content == "{\"password\": \"a\\\"b\\\\c\\n\\u0001\\u001B/\u00E9\\u2028\"}", "the relaxed encoder's spelling");
        Assert.True(Values(content)[0].Value == value, "re-reads to the value");
    }

    [Fact]
    public void String_Astral()
    {
        const string value = "\uD83D\uDE00x";
        var (content, _, _) = Fill(PwMarker, Db(("pw", S(value))));
        Assert.True(content == "{\"password\": \"\\uD83D\\uDE00x\"}", "the escaped surrogate pair");
        Assert.True(Values(content)[0].Value == value, "re-reads to the value");
    }

    [Fact]
    public void String_LoneSurrogate()
    {
        var e = Refused("lone surrogate", PwMarker, Db(("pw", S("a\uD800b"))), JsonString(1, "pw:json", "pw"));
        Assert.IsType<JsonFillStyleException>(e);
    }

    /// <summary>D3: one row per listed spelling, in Spellings' order.</summary>
    [Fact]
    public void Rows_AreTheSpellings()
    {
        const string value = "caf\u00E9-secret-value";
        var rows = JsonMarkerFill.Fill(PwMarker, Db(("pw", S(value))), TextWriter.Null, "v.json").Applied;
        Assert.True(rows.SequenceEqual(JsonMarkerFill.Spellings(value).Select(s => ("pw", value, s))), "a row per spelling");
        Assert.Equal(3, rows.Count);
    }

    // ---- numbers ----

    [Fact]
    public void Number() => Filled("Number", "{\"pin\": \"# tswap: pin:json:plain\"}", PwPin(), "{\"pin\": 1234}");

    [Theory]
    [InlineData("1234", "int/int")]
    [InlineData("-5", "int/int")]
    [InlineData("-0", "int/int")]
    [InlineData("0", "int/int")]
    [InlineData("1.5", "float/float")]
    [InlineData("0.0", "float/float")]
    [InlineData("1.0e+5", "float/float")]
    [InlineData("1e5", "float/str")]
    [InlineData("1E+5", "float/str")]
    [InlineData("0.5e5", "float/str")]
    [InlineData("1E400", "float/str")]
    public void Number_Shapes(string value, string plainType)
    {
        Assert.Equal(plainType, YamlTypes.PlainTypeOf(value));
        var (content, _, _) = Fill("{\"pin\": \"# tswap: pin:json:plain\"}", Db(("pin", S(value, plainType))));
        Assert.True(content == "{\"pin\": " + value + "}", "written raw");
        var scalar = Values(content)[0];
        Assert.True(scalar.JsonType == JsonTokenType.Number && scalar.Value == value, "a Number with that text");
    }

    [Fact]
    public void Number_NoPlainType() =>
        Refused("no plain-type", "{\"pin\": \"# tswap: pin:json:plain\"}", Db(("pin", S("1234"))),
            MarkerFillTests.NoPlainType(1, "pin:json:plain", "pin"));

    [Fact]
    public void Number_UnreadablePlainType() =>
        Refused("unreadable plain-type", "{\"pin\": \"# tswap: pin:json:plain\"}", Db(("pin", S("1234", "int"))),
            MarkerFillTests.UnreadablePlainType(1, "pin:json:plain", "pin", "int"));

    [Fact]
    public void Number_TypeMismatch()
    {
        var e = Refused("mismatch", "{\"pin\": \"# tswap: pin:json:plain\"}", Db(("pin", S("1234", "str/str"))),
            JsonPlain(1, "pin:json:plain", "pin", "str/str"));
        Assert.IsType<JsonFillStyleException>(e);
    }

    [Theory]
    [InlineData("1_000", "str/int")]
    [InlineData("0123", "int/int")]
    [InlineData("+1", "int/int")]
    public void Number_NotJson(string value, string plainType)
    {
        Assert.Equal(plainType, YamlTypes.PlainTypeOf(value));
        Refused(value, "{\"pin\": \"# tswap: pin:json:plain\"}", Db(("pin", S(value, plainType))),
            JsonPlain(1, "pin:json:plain", "pin", plainType));
    }

    [Theory]
    [InlineData("[1]")]
    [InlineData("{\"a\": 1}")]
    [InlineData("\"abc\"")]
    [InlineData("x")]
    public void Number_NotANumber(string value)
    {
        var plainType = YamlTypes.PlainTypeOf(value);
        Assert.Equal("str/str", plainType);
        Refused(value, "{\"pin\": \"# tswap: pin:json:plain\"}", Db(("pin", S(value, plainType))),
            JsonPlain(1, "pin:json:plain", "pin", plainType));
    }

    // ---- the moved Json_J6 inputs (owner-sanctioned 2026-12-07) ----

    [Theory]
    [InlineData("v.json")]
    [InlineData("V.JSONC")]
    public void J6_PlainInputs(string file) =>
        Filled(file, "{\"k\": \"# tswap: pin:json:plain\"}", PwPin(), "{\"k\": 1234}", file);

    [Fact]
    public void Previous_String() =>
        Filled("previous", "{\"k\": \"# tswap: pin:previous:json\"}", Db(("pin", S("xyz", previous: "abc"))), "{\"k\": \"abc\"}");

    [Fact]
    public void Previous_Missing()
    {
        var db = Db(("pin", S("1234", "int/int")));
        var expected = Assert.ThrowsAny<Exception>(() => db.ResolveToken("pin:previous", " (line 1)")).Message;
        Refused("no previous value", "{\"k\": \"# tswap: pin:previous:json\"}", db, expected);
    }

    [Fact]
    public void Number_Previous() =>
        Filled("previous plain", "{\"k\": \"# tswap: pin:previous:json:plain\"}", Db(("pin", S("5678", "int/int", previous: "1234"))),
            "{\"k\": 1234}");

    // ---- positions and bytes ----

    [Fact]
    public void Positions()
    {
        Filled("nested", "[\"# tswap: pw:json\", {\"a\": [\"# tswap: pin:json:plain\"]}]", PwPin(), "[\"hunter2\", {\"a\": [1234]}]");
        Filled("root", "\"# tswap: pw:json\"", PwPin(), "\"hunter2\"");
    }

    [Fact]
    public void Minified_ManyOnOneLine() =>
        Filled("minified", "{\"a\":\"# tswap: pw:json\",\"b\":\"# tswap: pw:json\",\"c\":\"# tswap: pin:json:plain\"}", PwPin(),
            "{\"a\":\"hunter2\",\"b\":\"hunter2\",\"c\":1234}");

    [Fact]
    public void Jsonc_Kept() =>
        Filled("jsonc", "// c\n{\r\n  \"password\": \"# tswap: pw:json\", /* c */\r\n  \"list\": [1,],\r\n}\r\n", PwPin(),
            "// c\n{\r\n  \"password\": \"hunter2\", /* c */\r\n  \"list\": [1,],\r\n}\r\n", "v.jsonc");

    [Fact]
    public void Bom_Kept()
    {
        var (content, _, _) = Fill("\uFEFF" + PwMarker, PwPin());
        Assert.True(content == "\uFEFF{\"password\": \"hunter2\"}", "U+FEFF kept at index 0, filled");
    }

    [Fact]
    public void NonAsciiBefore() =>
        Filled("non-ASCII before", "{\"n\u00E9\": \"\uD83D\uDE00\", \"password\": \"# tswap: pw:json\"}", PwPin(),
            "{\"n\u00E9\": \"\uD83D\uDE00\", \"password\": \"hunter2\"}");

    [Fact]
    public void Duplicates() =>
        Filled("duplicates", "{\"a\": \"# tswap: pw:json\", \"a\": \"# tswap: pin:json:plain\"}", PwPin(), "{\"a\": \"hunter2\", \"a\": 1234}");

    [Theory]
    [InlineData("x.json5")]
    [InlineData("x.ndjson")]
    [InlineData("x.json-seq")]
    [InlineData("values.json.tmpl")]
    [InlineData("V.JSONC")]
    public void FamilyNames(string file) => Filled(file, "{\"k\": \"# tswap: pin:json\"}", PwPin(), "{\"k\": \"1234\"}", file);

    // ---- refusals ----

    [Fact]
    public void Refuse_Key() => Refused("key", "{\"# tswap: pw:json\": 1}", PwPin(), JK(1, "pw:json"));

    [Fact]
    public void Refuse_TrailingText() => Refused("trailing", "{\"k\": \"# tswap: pw:json and more\"}", PwPin(), JM(1));

    [Fact]
    public void Refuse_InLongerString() => Refused("longer", "{\"k\": \"use # tswap: pin:json\"}", PwPin(), JM(1));

    [Fact]
    public void Refuse_InComment()
    {
        Refused("comment", "{\"k\": \"x\" /* # tswap: pin:json */}", PwPin(), JM(1), "v.jsonc");
        Refused("line comment, line 2", "{\"k\": \"# tswap: pw:json\",\n// # tswap: pin:json\n\"j\": 1}", PwPin(), JM(2), "v.jsonc");
    }

    [Fact]
    public void Refuse_InUndecodable() => Refused("undecodable", "{\"k\": \"# tswap: pw:json\\ud800\"}", PwPin(), JM(1));

    [Fact]
    public void Refuse_Order() => Refused("order", "{\"a\": \"use # tswap: x\", \"b\": \"# tswap: pin\"}", PwPin(), JM(1));

    [Fact]
    public void Refuse_SizeCap()
    {
        const string head = "{\"p\": \"# tswap: pw:json\", \"x\": \"";
        string Of(int length) => head + new string('a', length - head.Length - 2) + "\"}";
        Assert.Equal(MarkerFill.MaxLength + 1, Of(MarkerFill.MaxLength + 1).Length);
        Refused("cap + 1", Of(MarkerFill.MaxLength + 1), PwPin(), MarkerFill.SizeText);
        var (content, _, _) = Fill(Of(MarkerFill.MaxLength), PwPin());
        Assert.True(content.StartsWith("{\"p\": \"hunter2\", ", StringComparison.Ordinal), "the cap itself fills");
    }

    [Fact]
    public void Refuse_LoneSurrogateText()
    {
        Refused("after the root", PwMarker + " \uD800", PwPin(), J3("v.json"));
        Refused("in a string", "{\"p\": \"# tswap: pw:json\", \"q\": \"a\uD800\"}", PwPin(), J3("v.json"));
    }

    [Fact]
    public void NotFound() => Refused("not found", "{\"k\": \"# tswap: x:json\"}", PwPin(), "Secret 'x' not found (line 1)");

    /// <summary>T73's texts J1, J2, J4, J5, the dotted, conflict and no-name rows, from the engine itself.</summary>
    [Fact]
    public void J1_To_J5_Unchanged()
    {
        (string Row, string Input, string Expected)[] rows =
        [
            ("J1", "{\"k\": \"\"  # tswap: pin}", MarkerFillTests.J1("v.json", 1)),
            ("J2", new string('[', 65) + "\"# tswap: pin:json\"" + new string(']', 65), MarkerFillTests.J2("v.json", 1)),
            ("J4", "{\"k\": \"# tswap: pin\"}", MarkerFillTests.J4("pin", 1)),
            ("J5", "{\"k\": \"# tswap: pin:single\"}", MarkerFillTests.J5("pin:single", 1)),
            ("dotted", "{\"k\": \"# tswap: db.username\"}", Validation.FieldTokenMessage("# tswap: db.username", "db") + " (line 1)"),
            ("conflict", "{\"k\": \"# tswap: pin:json:single\"}", MarkerSyntaxTests.Refusal("pin:json:single", 1, MarkerSyntaxTests.Conflict("json", "single"))),
            ("no name", "{\"k\": \"# tswap: :plain\"}", MarkerSyntaxTests.Refusal(":plain", 1, MarkerSyntaxTests.UnknownPart)),
        ];
        foreach (var (row, input, expected) in rows)
        {
            var e = Assert.ThrowsAny<Exception>(() => JsonMarkerFill.Fill(input, PwPin(), TextWriter.Null, "v.json"));
            Assert.True(e.Message == expected, row);
        }
    }

    [Fact]
    public void Burned_Warns_OnlyWhenFilled()
    {
        var db = Db(("pw", S(Hunter, burned: true)), ("pin", S("1234")));
        var (content, _, warnings) = Fill("{\"p\": \"# tswap: pw:json\"}", db);
        Assert.True(content == "{\"p\": \"hunter2\"}", "filled");
        Assert.Equal("Warning: Secret 'pw' is burned (line 1) \u2014 applying anyway; rotate this secret after use" + Environment.NewLine, warnings);

        // The second marker is refused at its value (no plain-type), after the burned marker's value was resolved.
        Refused("second marker", "{\"p\": \"# tswap: pw:json\",\n\"q\": \"# tswap: pin:json:plain\"}", db,
            MarkerFillTests.NoPlainType(2, "pin:json:plain", "pin"));
    }

    // ---- Verify (D3 step 5) ----

    private const string TwoMarkers = "{\"a\": \"# tswap: pw:json\", \"b\": \"# tswap: pin:json:plain\"}";

    private static JsonFillTarget Target(string marker, string written, bool plain, string value)
    {
        var start = TwoMarkers.IndexOf(marker, StringComparison.Ordinal);
        return new JsonFillTarget(start, start + marker.Length, written, plain, value);
    }

    [Fact]
    public void Verify_Holds() =>
        Assert.Equal(-1, JsonMarkerFill.Verify(TwoMarkers, "{\"a\": \"hunter2\", \"b\": 1234}",
            [Target("\"# tswap: pw:json\"", "\"hunter2\"", false, Hunter), Target("\"# tswap: pin:json:plain\"", "1234", true, "1234")]));

    [Fact]
    public void Verify_Culprit() =>
        Assert.Equal(1, JsonMarkerFill.Verify(TwoMarkers, "{\"a\": \"hunter2\", \"b\": 1235}",
            [Target("\"# tswap: pw:json\"", "\"hunter2\"", false, Hunter), Target("\"# tswap: pin:json:plain\"", "1235", true, "1234")]));

    [Fact]
    public void Verify_StringCulprit() =>
        Assert.Equal(0, JsonMarkerFill.Verify(TwoMarkers, "{\"a\": \"hunter3\", \"b\": 1234}",
            [Target("\"# tswap: pw:json\"", "\"hunter3\"", false, Hunter), Target("\"# tswap: pin:json:plain\"", "1234", true, "1234")]));

    // ---- the corpus ----

    public static TheoryData<string> AllEvil()
    {
        var data = new TheoryData<string>();
        foreach (var c in EvilValues.Cases)
            data.Add(c.Name);
        data.Add("long-4096");
        return data;
    }

    [Theory]
    [MemberData(nameof(AllEvil))]
    public void EvilRoundTrip(string caseName)
    {
        var value = caseName == "long-4096" ? EvilValues.LongValue(4096) : EvilValues.Get(caseName).Value;
        var db = Db(("pw", S(value, "str/str")));
        const string input = "{\"k\": \"# tswap: pw:json\"}";
        if (UnicodeText.FindLoneSurrogate(value) is not null)
        {
            Refused(caseName, input, db, JsonString(1, "pw:json", "pw"));
        }
        else
        {
            var (content, _, _) = Fill(input, db);
            Assert.True(content.StartsWith("{\"k\": \"", StringComparison.Ordinal) && content.EndsWith("\"}", StringComparison.Ordinal),
                $"{caseName}: otherwise identical");
            var values = Values(content);
            Assert.True(values.Count == 1 && values[0].JsonType == JsonTokenType.String && values[0].Value == value,
                $"{caseName}: re-reads to the value");
        }
        Refused(caseName + ", plain", "{\"k\": \"# tswap: pw:json:plain\"}", db, JsonPlain(1, "pw:json:plain", "pw", "str/str"));
    }

    public static TheoryData<string> EvilNames() => MarkerYamlTests.EvilNames();

    [Theory]
    [MemberData(nameof(EvilNames))]
    public void NoValueInRefusals(string caseName)
    {
        var value = EvilValues.Get(caseName).Value;
        var mismatch = YamlTypes.PlainTypeOf(value) == "int/int" ? "str/str" : "int/int";
        var plain = Db(("pw", S(value)));
        (string Row, string Input, SecretsDb Db, string File)[] rows =
        [
            ("JK", "{\"# tswap: pw:json\": 1}", plain, "v.json"),
            ("JW", "{\"k\": \"# tswap: pw:json and more\"}", plain, "v.json"),
            ("JM", "{\"k\": \"use # tswap: pw:json\"}", plain, "v.json"),
            ("JM comment", "{\"k\": \"x\" /* # tswap: pw:json */}", plain, "v.jsonc"),
            ("JM undecodable", "{\"k\": \"# tswap: pw:json\\ud800\"}", plain, "v.json"),
            ("J4", "{\"k\": \"# tswap: pw\"}", plain, "v.json"),
            ("not found", "{\"k\": \"# tswap: x:json\"}", plain, "v.json"),
            ("no previous", "{\"k\": \"# tswap: pw:previous:json\"}", plain, "v.json"),
            ("no plain-type", "{\"k\": \"# tswap: pw:json:plain\"}", plain, "v.json"),
            ("plain mismatch", "{\"k\": \"# tswap: pw:json:plain\"}", Db(("pw", S(value, mismatch))), "v.json"),
            ("plain str/str", "{\"k\": \"# tswap: pw:json:plain\"}", Db(("pw", S(value, "str/str"))), "v.json"),
            ("plain not JSON", "{\"k\": \"# tswap: pw:json:plain\"}", Db(("pw", S(value + "_1", YamlTypes.PlainTypeOf(value + "_1")))), "v.json"),
        ];
        var variants = Redaction.Variants(value);
        foreach (var (row, input, db, file) in rows)
        {
            var e = Assert.ThrowsAny<Exception>(() => Apply.ApplySecretsReporting(input, db, TextWriter.Null, file));
            foreach (var v in variants)
                Assert.False(e.Message.Contains(v, StringComparison.Ordinal), $"case {caseName}, {row}: no form of the value");
        }
    }

    // ---- the reported spellings (D3 step 3) ----

    /// <summary>
    /// Each value's spellings, deduplicated, in D3's order. Written from each definition and checked against the real
    /// encoders on 2026-12-07: .NET 11 JsonEncodedText (relaxed and default), CPython json.dumps, Go 1.26 json.Marshal,
    /// Node JSON.stringify; PHP from php-src's php_json_escape_string (master).
    /// </summary>
    internal static readonly (string Value, string[] Spellings)[] SpellingTable =
    [
        ("it\"s-a-secret", ["it\"s-a-secret", "it\\\"s-a-secret", "it\\u0022s-a-secret"]),
        ("caf\u00E9-secret-value", ["caf\u00E9-secret-value", "caf\\u00E9-secret-value", "caf\\u00e9-secret-value"]),
        ("x\uD83D\uDE00-secret-value", ["x\uD83D\uDE00-secret-value", "x\\uD83D\\uDE00-secret-value", "x\\ud83d\\ude00-secret-value"]),
        ("a<&>'=+b-secret", ["a<&>'=+b-secret", "a\\u003C\\u0026\\u003E\\u0027=\\u002Bb-secret", "a\\u003c\\u0026\\u003e\\u0027=\\u002bb-secret", "a\\u003c\\u0026\\u003e'=+b-secret"]),
        ("a/b-secret-value", ["a/b-secret-value", "a\\/b-secret-value"]),
        ("a\u000B\u007F-secret-value", ["a\u000B\u007F-secret-value", "a\\u000B\\u007F-secret-value", "a\\u000b\\u007f-secret-value", "a\\u000b\u007F-secret-value"]),
        ("a`b-secret-value", ["a`b-secret-value", "a\\u0060b-secret-value"]),
        ("a\\u004A-secret", ["a\\u004A-secret", "a\\\\u004A-secret"]),
        // Beyond the brief's list (the break-it-once for spellings 5 and 8): with the values above, 5 always equals an
        // earlier spelling and 8 equals 9, so dropping either changed nothing. Here 5 and 8 each come first.
        ("q\"caf\u00E9-secret", ["q\"caf\u00E9-secret", "q\\\"caf\u00E9-secret", "q\\u0022caf\\u00E9-secret", "q\\u0022caf\\u00e9-secret", "q\\\"caf\\u00e9-secret", "q\\\"caf\\u00E9-secret"]),
        ("a<caf\u00E9\u0008-secret", ["a<caf\u00E9\u0008-secret", "a<caf\u00E9\\b-secret", "a\\u003Ccaf\\u00E9\\b-secret", "a\\u003ccaf\\u00e9\\b-secret", "a<caf\\u00e9\\b-secret", "a<caf\\u00E9\\b-secret", "a<caf\u00E9\\u0008-secret", "a\\u003ccaf\u00E9\\b-secret", "a\\u003ccaf\u00E9\\u0008-secret"]),
    ];

    [Fact]
    public void Spellings_Table()
    {
        for (var i = 0; i < SpellingTable.Length; i++)
        {
            var (value, expected) = SpellingTable[i];
            Assert.True(JsonMarkerFill.Spellings(value).SequenceEqual(expected), $"row {i}: the spellings");
        }
        // Spelling 4 leaves u004A after an escaped backslash pair upper-case.
        var u004A = JsonMarkerFill.Spellings("a\\u004A-secret");
        Assert.DoesNotContain(u004A, s => s.Contains("u004a", StringComparison.Ordinal));
    }

    // ---- Run with only (B4b's core) ----

    [Fact]
    public void Run_OnlyItsMarkers()
    {
        const string input = "{\"a\": \"# tswap: old:json:bogus\", \"n\": \"see # tswap: x\", \"p\": \"# tswap: pw:json\"}";
        const string marker = "\"# tswap: pw:json\"";
        var (content, applied) = JsonMarkerFill.Run(input, PwPin(), TextWriter.Null, "v.json",
            new HashSet<int> { input.IndexOf(marker, StringComparison.Ordinal) });
        Assert.True(content == input.Replace(marker, "\"hunter2\"", StringComparison.Ordinal), "p filled, the rest unchanged");
        Assert.True(applied.Select(r => r.Token).Distinct().SequenceEqual(["pw"]), "pw's rows only");
        Assert.ThrowsAny<Exception>(() => JsonMarkerFill.Fill(input, PwPin(), TextWriter.Null, "v.json"));
    }

    [Fact]
    public void Run_StyleIsTyped()
    {
        const string input = "{\"pin\": \"# tswap: pin:json:plain\"}";
        var db = Db(("pin", S("1_000", "str/int")));
        var expected = JsonPlain(1, "pin:json:plain", "pin", "str/int");
        var run = Assert.Throws<JsonFillStyleException>(() =>
            JsonMarkerFill.Run(input, db, TextWriter.Null, "v.json", new HashSet<int> { input.IndexOf("\"#", StringComparison.Ordinal) }));
        Assert.True(run.Message == expected, "Run's text");
        var fill = Assert.Throws<JsonFillStyleException>(() => JsonMarkerFill.Fill(input, db, TextWriter.Null, "v.json"));
        Assert.True(fill.Message == expected, "Fill's text");
    }

    [Fact]
    public void Run_OnlyNotAMarkerToken_IsAnInternalError()
    {
        Assert.Throws<InvalidOperationException>(() =>
            JsonMarkerFill.Run(PwMarker, PwPin(), TextWriter.Null, "v.json", new HashSet<int> { 1 }));
        Assert.Throws<InvalidOperationException>(() =>
            JsonMarkerFill.Run(PwMarker, PwPin(), TextWriter.Null, "v.json", new HashSet<int> { 0 }));
    }
}
