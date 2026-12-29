using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SecretLocator;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using TswapCore.Fields;
using TswapCore.Markers;
using TswapTests.Markers;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B4b (#171), Task 1: the JSON plan (D2-D6): the placeholders and edits, the bounded trial, D6's verification and
/// <see cref="JsonMarkerFill.FillInserted"/>, through a dry run whose plan is read with
/// <see cref="ExtractCommand.ResultObserverForTests"/>. Fixtures are written as bytes; whole texts are compared with
/// <c>Assert.True(equal, row)</c>, never printed.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExtractJsonPlanTests
{
    private static readonly string Ghp = Samples.Ghp;

    private sealed record Plan((int Exit, string Out, string Err) Run, ExtractScanResult? Result, JsonElement? Json);

    private static void WriteBytes(ScanFixture f, string name, string text) =>
        File.WriteAllBytes(Path.Combine(f.Root, name), Encoding.UTF8.GetBytes(text));

    /// <summary>A dry run (text, then --json) over the files written; the plan of the --json run.</summary>
    private static Plan ScanFiles(ScanFixture f, params string[] names)
    {
        ExtractScanResult? result = null;
        ExtractCommand.ResultObserverForTests = r => result = r;
        try
        {
            var run = f.Run(["--dry-run", .. names]);
            var (_, json, _) = f.Run(["--dry-run", "--json", .. names]);
            return new Plan(run, result, run.Exit == 1 ? null : JsonDocument.Parse(json).RootElement.Clone());
        }
        finally
        {
            ExtractCommand.ResultObserverForTests = null;
        }
    }

    private static Plan Scan(ScanFixture f, string text, string name = "a.json")
    {
        WriteBytes(f, name, text);
        return ScanFiles(f, name);
    }

    private static PlannedRewrite? RewriteOf(Plan plan, string name = "a.json") =>
        plan.Result!.Rewrites.SingleOrDefault(r => Path.GetFileName(r.File.Entry.FullPath) == name);

    private static List<(string Action, string? Reason)> Items(Plan plan) =>
        [.. ScanFixture.Items(plan.Json!.Value).Select(i => (i.GetProperty("action").GetString()!, i.TryGetProperty("reason", out var r) ? r.GetString() : null))];

    private static string? PlainType(Plan plan, string name) =>
        plan.Result!.Records.Single(r => r.Name == name).Edits.SingleOrDefault(e => e.Name == FieldRules.PlainTypeField)?.Value;

    private static ExtractItem Item(Plan plan, string key) =>
        plan.Result!.Items.Single(i => i.Source is ItemSource.Value && i.Path.Segment is { Text: { } t } && t == key);

    private static void Rewrites(string row, string original, string expected, string name = "a.json")
    {
        using var f = new ScanFixture();
        var plan = Scan(f, original, name);
        Assert.Equal(0, plan.Run.Exit);
        Assert.True(RewriteOf(plan, name)?.Rewritten == expected, row);
        ExtractVaultTests.NoValue(plan.Run, row, "hunter2");
    }

    // ---- the placeholder ----

    [Fact]
    public void String() =>
        Rewrites("string", "{\"password\": \"hunter2\"}", "{\"password\": \"# tswap: a-password:json\"}");

    [Fact]
    public void Number()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "{\"pin\": 1234}");
        Assert.Equal(0, plan.Run.Exit);
        Assert.True(RewriteOf(plan)?.Rewritten == "{\"pin\": \"# tswap: a-pin:json:plain\"}", "number");
        Assert.Equal("int/int", PlainType(plan, "a-pin"));
    }

    /// <summary>#541: D5's pairs for tokens that YAML's core schema and 1.1 may read differently, each stored as its token text.</summary>
    [Theory]
    [InlineData("-0", "int/int")]
    [InlineData("0.0", "float/float")]
    [InlineData("1E400", "float/str")]
    public void Number_Pairs(string token, string pair)
    {
        using var f = new ScanFixture();
        var plan = Scan(f, $"{{\"pin\": {token}}}");
        Assert.True(RewriteOf(plan)?.Rewritten == "{\"pin\": \"# tswap: a-pin:json:plain\"}", token);
        Assert.Equal(pair, PlainType(plan, "a-pin"));
        Assert.True(Item(plan, "pin").StoredValue == token, token + " stored as its token text");
    }

    [Fact]
    public void Number_FloatStr()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "{\"pin\": 1e5}");
        Assert.True(RewriteOf(plan)?.Rewritten == "{\"pin\": \"# tswap: a-pin:json:plain\"}", "1e5");
        Assert.Equal("float/str", PlainType(plan, "a-pin"));
        Assert.True(Item(plan, "pin").StoredValue == "1e5", "1e5 stored as its token text");
    }

    [Fact]
    public void Previous()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-prev-value", "ingest", "db-pass");
        f.Machine.Ok("Zq9-curr-value", "ingest", "--rotate", "db-pass");
        var plan = Scan(f, "{\"password\": \"Zq9-prev-value\"}");
        Assert.Equal(0, plan.Run.Exit);
        Assert.True(RewriteOf(plan)?.Rewritten == "{\"password\": \"# tswap: db-pass:previous:json\"}", "previous");
    }

    [Fact]
    public void PreviousNumber()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("98761234", "ingest", "db-pin");
        f.Machine.Ok("Zq9-curr-pin", "ingest", "--rotate", "db-pin");
        var plan = Scan(f, "{\"pin\": 98761234}");
        Assert.Equal(0, plan.Run.Exit);
        Assert.True(RewriteOf(plan)?.Rewritten == "{\"pin\": \"# tswap: db-pin:previous:json:plain\"}", "previous number");
    }

    [Fact]
    public void Escaped()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "{\"password\": \"p\\u0040ss-word\"}");
        Assert.True(RewriteOf(plan)?.Rewritten == "{\"password\": \"# tswap: a-password:json\"}", "escaped");
        Assert.True(Item(plan, "password").StoredValue == "p" + "\u0040" + "ss-word", "escaped: the decoded value stored");
    }

    [Fact]
    public void SurrogatePair()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "{\"password\": \"\\ud83d\\ude00-x\"}");
        Assert.True(RewriteOf(plan)?.Rewritten == "{\"password\": \"# tswap: a-password:json\"}", "surrogate pair");
        Assert.True(Item(plan, "password").StoredValue == "\uD83D\uDE00-x", "surrogate pair: U+1F600 stored");
    }

    [Fact]
    public void NonAsciiBefore()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "{\"n\u00E9\": 1, \"e\": \"y\uD83D\uDE00\", \"password\": \"x\"}");
        Assert.Equal(0, plan.Run.Exit);
        Assert.True(RewriteOf(plan)?.Rewritten == "{\"n\u00E9\": 1, \"e\": \"y\uD83D\uDE00\", \"password\": \"# tswap: a-password:json\"}", "non-ASCII before");
    }

    [Fact]
    public void Bom_CrLf()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "\uFEFF{\r\n  \"password\": \"x\"\r\n}\r\n");
        Assert.Equal(0, plan.Run.Exit);
        var expected = Encoding.UTF8.GetBytes("\uFEFF{\r\n  \"password\": \"# tswap: a-password:json\"\r\n}\r\n");
        Assert.Equal([0xEF, 0xBB, 0xBF], expected[..3]);
        Assert.True(Encoding.UTF8.GetBytes(RewriteOf(plan)!.Rewritten).AsSpan().SequenceEqual(expected), "BOM and CRLF kept, as bytes");
    }

    [Fact]
    public void Jsonc() =>
        Rewrites("jsonc", "// c\n{\"password\": \"x\", /* c */ \"b\": [1,],}\n",
            "// c\n{\"password\": \"# tswap: a-password:json\", /* c */ \"b\": [1,],}\n", "a.jsonc");

    private static readonly Regex AnyPlaceholder = new("\"# tswap: [^\"]*\"");

    [Fact]
    public void Minified()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, $"{{\"a\":{{\"password\":\"x\",\"token\":\"y\"}},\"list\":[\"{Ghp}\"]}}");
        Assert.Equal(0, plan.Run.Exit);
        var rewritten = RewriteOf(plan)!.Rewritten;
        Assert.Equal(3, RewriteOf(plan)!.Edits.Count);
        Assert.True(rewritten.IndexOfAny(['\n', '\r']) < 0, "minified: one line");
        Assert.True(AnyPlaceholder.Replace(rewritten, "P") == "{\"a\":{\"password\":P,\"token\":P},\"list\":[P]}", "minified: no byte added outside the spans");
        ExtractVaultTests.NoValue(plan.Run, "minified", Ghp);
    }

    [Fact]
    public void ArrayUnderK()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "{\"password\": [\"a1\", \"b2\"]}");
        Assert.Equal(0, plan.Run.Exit);
        Assert.True(RewriteOf(plan)?.Rewritten == "{\"password\": [\"# tswap: a-password-0:json\", \"# tswap: a-password-1:json\"]}", "array under K");
    }

    [Fact]
    public void DocumentRoot()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, $"\"{Ghp}\"");
        Assert.Equal(0, plan.Run.Exit);
        var edit = Assert.Single(RewriteOf(plan)!.Edits);
        Assert.True(RewriteOf(plan)!.Rewritten == $"\"# tswap: {edit.Marker}\"" && edit.Marker.EndsWith(":json", StringComparison.Ordinal), "document root");
        ExtractVaultTests.NoValue(plan.Run, "document root", Ghp);
    }

    [Fact]
    public void Duplicates()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "{\"password\": \"a1\", \"password\": \"b2\"}");
        Assert.Equal(0, plan.Run.Exit);
        var edits = RewriteOf(plan)!.Edits;
        Assert.Equal(2, edits.Count);
        Assert.NotEqual(edits[0].Marker, edits[1].Marker);
        Assert.Equal(2, plan.Result!.Records.Count);
        Assert.True(AnyPlaceholder.Replace(RewriteOf(plan)!.Rewritten, "P") == "{\"password\": P, \"password\": P}", "duplicates: both converted");
    }

    // ---- markers already there ----

    [Fact]
    public void ExistingMarkerUntouched() =>
        Rewrites("existing marker", "{\"a\": \"# tswap: old:json\", \"password\": \"x\"}",
            "{\"a\": \"# tswap: old:json\", \"password\": \"# tswap: a-password:json\"}");

    [Fact]
    public void MalformedExistingMarker() =>
        Rewrites("malformed marker", "{\"a\": \"# tswap: old:json:bogus\", \"password\": \"x\"}",
            "{\"a\": \"# tswap: old:json:bogus\", \"password\": \"# tswap: a-password:json\"}");

    [Fact]
    public void StrayMarkerText()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "{\"note\": \"see # tswap: docs\", \"password\": \"x\"}");
        Assert.Equal(0, plan.Run.Exit);
        var rewritten = RewriteOf(plan)!.Rewritten;
        Assert.True(rewritten == "{\"note\": \"see # tswap: docs\", \"password\": \"# tswap: a-password:json\"}", "stray marker text: converted");
        // D6 (stated): B4a's whole fill of the result refuses with JM until that text is edited.
        var db = MarkerFillTests.Db(("a-password", MarkerFillTests.S("x")));
        var ex = Assert.ThrowsAny<TswapException>(() => JsonMarkerFill.Fill(rewritten, db, TextWriter.Null, "a.json"));
        Assert.True(ex.Message == JsonMarkerFillTests.JM(1), "stray marker text: JM");
    }

    /// <summary>
    /// #662: a JSON marker without the word json is left as it is, never stored, with a note (its key path and line, never
    /// its text) and exit 2; what else the file holds is planned as ever.
    /// </summary>
    [Theory]
    [InlineData("# tswap: Zq9name")]
    [InlineData("#tswap:Zq9name")]
    [InlineData("\\u0023 tswap: Zq9name")]
    [InlineData("# tswap: Zq9name:plain")]
    [InlineData("# tswap: Zq9name:previous")]
    public void MarkerWithoutJson_IsLeftAlone(string marker)
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "{\n\"password\": \"" + marker + "\"}");
        Assert.True(plan.Run.Exit == 2, plan.Run.Err);
        Assert.Null(RewriteOf(plan));
        Assert.Empty(Items(plan));
        Assert.Contains("  · line 2  password: a tswap marker without the word 'json', left as it is.", plan.Run.Out);
        var note = Assert.Single(plan.Json!.Value.GetProperty("notes").EnumerateArray().ToList());
        Assert.Equal(("marker-without-json", 2, "password"),
            (note.GetProperty("code").GetString(), note.GetProperty("line").GetInt32(), note.GetProperty("keyPath").GetString()));
        Assert.False(note.TryGetProperty("reason", out _), "no reason");
        ExtractVaultTests.NoValue(plan.Run, "marker without json", "Zq9name");

        var both = Scan(f, "{\"password\": \"" + marker + "\", \"token\": \"x\"}");
        Assert.Equal(2, both.Run.Exit);
        Assert.True(RewriteOf(both)?.Rewritten == "{\"password\": \"" + marker + "\", \"token\": \"# tswap: a-token:json\"}", "the other value is converted");
    }

    /// <summary>#662: a real run leaves the marker in the file, stores nothing for it and exits 2; two of them are two notes.</summary>
    [Fact]
    public void MarkerWithoutJson_RealRun()
    {
        using var f = new ScanFixture();
        const string text = "{\"password\": \"# tswap: db\", \"passwords\": [\"# tswap: db\"], \"token\": \"hunter2-Zq9\"}";
        WriteBytes(f, "a.json", text);
        var run = f.Run(["a.json"]);
        Assert.True(run.Exit == 2, run.Err);
        Assert.Equal(text.Replace("hunter2-Zq9", "# tswap: a-token:json"), File.ReadAllText(Path.Combine(f.Root, "a.json")));
        Assert.Equal(2, run.Out.Split("a tswap marker without the word 'json'").Length - 1);
        // With -v, the note only, not also as a value an exclusion silenced.
        f.Machine.Verbose = true;
        var verbose = f.Run(["--dry-run", "a.json"]);
        Assert.True(verbose.Exit == 2, verbose.Err);
        Assert.Contains("silenced:", verbose.Out); // the marker with json that the run wrote
        Assert.DoesNotContain("password: silenced:", verbose.Out);
        Assert.DoesNotContain("passwords[0]: silenced:", verbose.Out);
    }

    /// <summary>#662: a string that only begins like a marker, one in YAML, a key and one with the word stay as they were.</summary>
    [Fact]
    public void NotAMarkerWithoutJson()
    {
        using var f = new ScanFixture();
        var stored = Scan(f, "{\"password\": \"# tswap: db and more\"}");
        Assert.Equal(0, stored.Run.Exit);
        Assert.True(Item(stored, "password").StoredValue == "# tswap: db and more", "text after the name: a value");
        foreach (var quiet in new[] { "{\"password\": \"# tswap: db:json\"}", "{\"# tswap: db\": 1}" })
        {
            var plan = Scan(f, quiet);
            Assert.Equal(0, plan.Run.Exit);
            Assert.Empty(plan.Json!.Value.GetProperty("notes").EnumerateArray());
        }
        var yaml = Scan(f, "password: '# tswap: db'\n", "a.yaml");
        Assert.DoesNotContain("without the word", yaml.Run.Out);
    }

    /// <summary>
    /// #662: a "name" with a secret's known shape is a secret in the wrong place: left in the file, reported as one (exit 3),
    /// with no second note. (0.4.0 converted it: the fill then gave the marker's text back, token and all.)
    /// </summary>
    [Fact]
    public void MarkerWithoutJson_HoldingASecret()
    {
        using var f = new ScanFixture();
        var text = $"{{\"note\": \"# tswap: {Ghp}\"}}";
        var plan = Scan(f, text);
        Assert.Equal(3, plan.Run.Exit);
        Assert.Equal([("left-in-place", "excluded-shape")], Items(plan));
        Assert.Empty(plan.Json!.Value.GetProperty("notes").EnumerateArray());
        ExtractVaultTests.NoValue(plan.Run, "secret as a name", Ghp);

        var run = f.Run(["a.json"]);
        Assert.Equal(3, run.Exit);
        Assert.True(File.ReadAllText(Path.Combine(f.Root, "a.json")) == text, "the file changed");
        Assert.StartsWith("a-note ", f.Machine.Ok("", "names")); // stored, as any secret that stays in its file
    }

    /// <summary>#662: a "name" that repeats a stored value is that repeat's item (exit 3), with no second note.</summary>
    [Fact]
    public void MarkerWithoutJson_RepeatingAStoredValue()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("hunter2-long-value", "ingest", "a-password");
        var plan = Scan(f, "{\"password\": \"hunter2-long-value\", \"token\": \"# tswap: hunter2-long-value\"}");
        Assert.Equal(3, plan.Run.Exit);
        Assert.Equal([("converted", null), ("left-in-place", "elsewhere")], Items(plan));
        Assert.Empty(plan.Json!.Value.GetProperty("notes").EnumerateArray());
        ExtractVaultTests.NoValue(plan.Run, "a stored value as a name", "hunter2-long-value");
    }

    // ---- left in place ----

    [Fact]
    public void KeyItem()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, $"{{\"{Ghp}\": 1}}");
        Assert.Equal([("left-in-place", ItemReasons.Key)], Items(plan));
        Assert.Null(RewriteOf(plan));
        ExtractVaultTests.NoValue(plan.Run, "key item", Ghp);
    }

    [Fact]
    public void NotStorable()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "{\"password\": \"\\ud800\"}");
        Assert.Equal([("left-in-place", ItemReasons.NotStorable)], Items(plan));
        Assert.Null(RewriteOf(plan));
        Assert.Empty(plan.Result!.Records);
    }

    [Fact]
    public void TrialTooLong()
    {
        using var f = new ScanFixture();
        // A block comment brings the file to exactly MarkerFill.MaxLength; the markers are longer than the values they replace.
        var body = "{\"password\": \"Zq9-long\", \"token\": \"Zq9-long-2\"}";
        var filler = "/*" + new string('c', MarkerFill.MaxLength - body.Length - 5) + "*/\n";
        Assert.Equal(MarkerFill.MaxLength, filler.Length + body.Length);
        var plan = Scan(f, filler + body, "a.jsonc");
        Assert.Equal([("left-in-place", ItemReasons.StyleNotExact), ("left-in-place", ItemReasons.StyleNotExact)], Items(plan));
        Assert.Empty(plan.Result!.Rewrites);
        Assert.Equal(2, plan.Result.Records.Count);
        Assert.Contains(ExtractPlan.TooLongSentence, plan.Run.Out);
    }

    // ---- the trial and verification ----

    [Fact]
    public void Trial_NonStyleException()
    {
        using var f = new ScanFixture();
        ExtractPlan.FillForTests = (_, _, _) => throw new Exception("Secret 'a-password' not found (line 1)");
        try
        {
            var plan = Scan(f, "{\"password\": \"Zq9-trial\"}");
            Assert.Equal(1, plan.Run.Exit);
            Assert.Equal("", plan.Run.Out);
            Assert.Contains(ExtractPlan.VerifyFailed("a.json"), plan.Run.Err);
            Assert.DoesNotContain("not found (line 1)", plan.Run.Err);
        }
        finally
        {
            ExtractPlan.FillForTests = null;
        }
    }

    [Fact]
    public void Verify_A_Fails()
    {
        using var f = new ScanFixture();
        const string original = "{\r\n  \"password\": \"Zq9-verify\"\r\n}\r\n";
        // The CR of the last line break dropped, after every edit: every placeholder stays at its MarkerStart.
        ExtractPlan.RewrittenForTests = text => text[..^2] + "\n";
        try
        {
            var plan = Scan(f, original);
            Assert.Equal(1, plan.Run.Exit);
            Assert.Contains(ExtractPlan.VerifyFailed("a.json"), plan.Run.Err);
            Assert.True(File.ReadAllText(Path.Combine(f.Root, "a.json")) == original, "verify a: the file unchanged");
            ExtractVaultTests.NoValue(plan.Run, "verify a", "Zq9-verify");
        }
        finally
        {
            ExtractPlan.RewrittenForTests = null;
        }
    }

    [Fact]
    public void Verify_B_Fails()
    {
        using var f = new ScanFixture();
        // An untouched number token's text changed in the rewritten text (pins the outcome only; (a) fails first).
        ExtractPlan.RewrittenForTests = text => text.Replace("\"b\": 1}", "\"b\": 1.0}");
        try
        {
            var plan = Scan(f, "{\"password\": \"Zq9-verify\", \"b\": 1}");
            Assert.Equal(1, plan.Run.Exit);
            Assert.Contains(ExtractPlan.VerifyFailed("a.json"), plan.Run.Err);
        }
        finally
        {
            ExtractPlan.RewrittenForTests = null;
        }
    }

    [Fact]
    public void Verify_C_Fails()
    {
        using var f = new ScanFixture();
        ExtractPlan.LookupForTests = lookup => new OtherValue(lookup);
        try
        {
            var plan = Scan(f, "{\"password\": \"Zq9-verify\"}");
            Assert.Equal(1, plan.Run.Exit);
            Assert.Contains(ExtractPlan.VerifyFailed("a.json"), plan.Run.Err);
        }
        finally
        {
            ExtractPlan.LookupForTests = null;
        }
    }

    /// <summary>A lookup that returns another value for every token (D6 (c) must see the difference).</summary>
    private sealed class OtherValue(ISecretLookup inner) : ISecretLookup
    {
        public bool Contains(string name) => inner.Contains(name);
        public bool HasPreviousValue(string name) => inner.HasPreviousValue(name);
        public bool IsBurnedToken(string token) => false;
        public string ResolveToken(string token, string? where = null) => "Zq9-another";
        public void ThrowIfUnreadable(string name) { }
        public string? FieldValue(string name, string field) => inner.FieldValue(name, field);
    }

    /// <summary>#541: (b) alone refuses an edit whose span isn't its value's, at either end; (a), (c) and the fill don't read the span.</summary>
    [Theory]
    [InlineData(1, 0)]
    [InlineData(0, 1)]
    [InlineData(0, -1)]
    public void Verify_B_EditSpan(int start, int end)
    {
        using var f = new ScanFixture();
        ExtractPlan.EditsForTests = edits => edits[0] = edits[0] with { Start = edits[0].Start + start, End = edits[0].End + end };
        try
        {
            var plan = Scan(f, "{\"password\": \"Zq9-verify\"}");
            Assert.Equal(1, plan.Run.Exit);
            Assert.Contains(ExtractPlan.VerifyFailed("a.json"), plan.Run.Err);
        }
        finally
        {
            ExtractPlan.EditsForTests = null;
        }
    }

    [Fact]
    public void PlaceholderAscii()
    {
        using var f = new ScanFixture();
        // Pinned jointly with (b) and (c): the JSON read and the fill refuse the same text.
        ExtractPlan.EditsForTests = edits => edits[0] = edits[0] with { Marker = "a-pass\"word:json" };
        ExtractPlan.RewrittenForTests = text => text.Replace("# tswap: a-password:json", "# tswap: a-pass\"word:json");
        try
        {
            var plan = Scan(f, "{\"password\": \"Zq9-verify\"}");
            Assert.Equal(1, plan.Run.Exit);
            Assert.Contains(ExtractPlan.VerifyFailed("a.json"), plan.Run.Err);
        }
        finally
        {
            ExtractPlan.EditsForTests = null;
            ExtractPlan.RewrittenForTests = null;
        }
    }

    [Theory]
    [InlineData('"')]
    [InlineData('.')]
    [InlineData('\u00E9')]
    [InlineData('\\')]
    [InlineData('\u00A0')]
    public void IsJsonPlaceholder_Refuses(char c)
    {
        const string valid = "\"# tswap: a-b:json\"";
        Assert.True(ExtractPlan.IsJsonPlaceholder(valid), "the valid form");
        var at = valid.IndexOf('-', StringComparison.Ordinal);
        Assert.False(ExtractPlan.IsJsonPlaceholder(valid[..at] + c + valid[(at + 1)..]), $"U+{(int)c:X4} in the name");
    }

    [Theory]
    [InlineData("\"# tswap: N:json\"")]
    [InlineData("\"# tswap: N:json:plain\"")]
    [InlineData("\"# tswap: N:previous:json\"")]
    [InlineData("\"# tswap: N:previous:json:plain\"")]
    public void IsJsonPlaceholder_Accepts(string placeholder) => Assert.True(ExtractPlan.IsJsonPlaceholder(placeholder), placeholder);

    // ---- numbers and plain-type across formats ----

    [Fact]
    public void YamlAndJsonSameValue()
    {
        using var f = new ScanFixture();
        WriteBytes(f, "a.yaml", "pin: 1234\n");
        WriteBytes(f, "b.json", "{\"pin\": 1234}");
        var plan = ScanFiles(f, "a.yaml", "b.json");
        Assert.Equal(0, plan.Run.Exit);
        var record = Assert.Single(plan.Result!.Records);
        Assert.Equal("int/int", PlainType(plan, record.Name));
        var consumers = record.Edits.Single(e => e.Name == ExtractFields.Consumers).Value!;
        Assert.Equal(2, consumers.Split('\n').Length);
        Assert.True(RewriteOf(plan, "b.json")?.Rewritten == $"{{\"pin\": \"# tswap: {record.Name}:json:plain\"}}", "b.json: json:plain");
    }

    [Fact]
    public void YamlPlainJsonString()
    {
        using var f = new ScanFixture();
        WriteBytes(f, "a.yaml", "pin: 1234\n");
        WriteBytes(f, "b.json", "{\"pin\": \"1234\"}");
        var plan = ScanFiles(f, "a.yaml", "b.json");
        Assert.Equal(0, plan.Run.Exit);
        var record = Assert.Single(plan.Result!.Records);
        Assert.True(RewriteOf(plan, "b.json")?.Rewritten == $"{{\"pin\": \"# tswap: {record.Name}:json\"}}", "b.json: json only");
    }

    [Fact]
    public void TypeConflict_Json()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("1234", "ingest", "pin-a");
        f.Machine.Ok("", "field", "set", "pin-a", "plain-type=str/str");
        var plan = Scan(f, "{\"pin\": 1234}");
        Assert.Equal([("left-in-place", ItemReasons.TypeConflict)], Items(plan));
        Assert.True(Item(plan, "pin").Reused == "vault", "type-conflict: stored already");
        Assert.Null(RewriteOf(plan));
    }

    [Fact]
    public void Kubernetes_Json()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "{\"kind\": \"Secret\", \"data\": {\"k\": \"aHVudGVyMg==\"}}");
        Assert.Equal([("left-in-place", ItemReasons.K8sData)], Items(plan));
        var item = Item(plan, "k");
        Assert.True(item.Decoded && item.StoredValue == "hunter2", "k8s-data: decoded stored");
        Assert.Null(RewriteOf(plan));
    }

    // ---- FillInserted ----

    [Fact]
    public void FillInserted_OnlyItsMarkers()
    {
        const string content = "{\"a\": \"# tswap: old:json:bogus\", \"n\": \"see # tswap: x\", \"p\": \"# tswap: pw:json\"}";
        var at = content.IndexOf("\"# tswap: pw:json\"", StringComparison.Ordinal);
        var db = MarkerFillTests.Db(("pw", MarkerFillTests.S("Zq9-pw-value")));

        var filled = JsonMarkerFill.FillInserted(content, new HashSet<int> { at }, db);

        Assert.True(filled == "{\"a\": \"# tswap: old:json:bogus\", \"n\": \"see # tswap: x\", \"p\": \"Zq9-pw-value\"}", "only its markers");
    }

    [Fact]
    public void FillInserted_StyleIsTyped()
    {
        const string content = "{\"pin\": \"# tswap: pin:json:plain\"}";
        var db = MarkerFillTests.Db(("pin", MarkerFillTests.S("1_000", plainType: "str/int")));

        var ex = Assert.Throws<MarkerStyleException>(() => JsonMarkerFill.FillInserted(content, new HashSet<int> { 8 }, db));

        Assert.True(ex.Message == JsonMarkerFillTests.JsonPlain(1, "pin:json:plain", "pin", "str/int"), "B4a's plain refusal text");
        // Fill keeps throwing B4a's type with the same text.
        var fill = Assert.Throws<JsonFillStyleException>(() => JsonMarkerFill.Fill(content, db, TextWriter.Null, "v.json"));
        Assert.True(fill.Message == ex.Message, "the same text");
    }

    [Fact]
    public void FillInserted_OtherIsNotStyle()
    {
        const string content = "{\"p\": \"# tswap: pw:json\"}";
        var ex = Assert.ThrowsAny<Exception>(() => JsonMarkerFill.FillInserted(content, new HashSet<int> { 6 }, MarkerFillTests.Db()));
        Assert.IsNotType<MarkerStyleException>(ex);
        Assert.Contains("not found", ex.Message);
    }
}
