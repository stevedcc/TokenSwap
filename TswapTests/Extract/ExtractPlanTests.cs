using System.Text.Json;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using TswapCore.Fields;
using TswapCore.Markers;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3a (#171), Task 5: the plan (D7): the markers and the edits, the trial fill, and D9's verification, through a
/// dry run whose plan is read with <see cref="ExtractCommand.ResultObserverForTests"/>. No vault write, no file write.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExtractPlanTests
{
    private sealed record Plan((int Exit, string Out, string Err) Run, ExtractScanResult? Result, JsonElement? Json);

    private static Plan Scan(ScanFixture f, string text, string name = "a.yaml")
    {
        File.WriteAllText(Path.Combine(f.Root, name), text);
        ExtractScanResult? result = null;
        ExtractCommand.ResultObserverForTests = r => result = r;
        try
        {
            var run = f.Run("--dry-run", name);
            var (_, json, _) = f.Run("--dry-run", "--json", name);
            return new Plan(run, result, run.Exit == 1 ? null : JsonDocument.Parse(json).RootElement.Clone());
        }
        finally
        {
            ExtractCommand.ResultObserverForTests = null;
        }
    }

    /// <summary>The file's rewritten text (null when the plan rewrites nothing).</summary>
    private static string? Rewritten(Plan plan) => Assert.Single(plan.Result!.Rewrites is { Count: > 0 } r ? r : [null!])?.Rewritten;

    private static List<(string Action, string? Reason)> Items(Plan plan) =>
        [.. ScanFixture.Items(plan.Json!.Value).Select(i => (i.GetProperty("action").GetString()!, i.TryGetProperty("reason", out var r) ? r.GetString() : null))];

    private static string? PlainType(Plan plan, string name) =>
        plan.Result!.Records.Single(r => r.Name == name).Edits.SingleOrDefault(e => e.Name == FieldRules.PlainTypeField)?.Value;

    private static void Rewrites(string original, string expected, string? plainType = null)
    {
        using var f = new ScanFixture();
        var plan = Scan(f, original);
        Assert.Equal(0, plan.Run.Exit);
        Assert.Equal(expected, Rewritten(plan));
        if (plainType is not null)
            Assert.Equal(plainType, PlainType(plan, "a-password"));
    }

    [Fact]
    public void Double() => Rewrites("password: \"x\\ty\"\n", "password: \"\"  # tswap: a-password\n");

    [Fact]
    public void Single() => Rewrites("password: 'it''s'\n", "password: \"\"  # tswap: a-password:single\n");

    [Fact]
    public void Plain() => Rewrites("password: hunter2  # c\n", "password: \"\"  # tswap: a-password:plain  # c\n", "str/str");

    [Fact]
    public void PlainInt()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "pin: 1234\n");
        Assert.Equal("pin: \"\"  # tswap: a-pin:plain\n", Rewritten(plan));
        Assert.Equal("int/int", PlainType(plan, "a-pin"));
    }

    [Fact]
    public void Previous()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-prev-value", "ingest", "db-pass");
        f.Machine.Ok("Zq9-curr-value", "ingest", "--rotate", "db-pass");
        var plan = Scan(f, "password: Zq9-prev-value\n");
        Assert.Equal("password: \"\"  # tswap: db-pass:previous:plain\n", Rewritten(plan));
    }

    [Fact]
    public void MultiLineDouble() => Rewrites("password: \"x\n  y\"\nb: 1\n", "password: \"\"  # tswap: a-password\nb: 1\n");

    [Fact]
    public void MultiLinePlain() => Rewrites("password: x\n  y\n", "password: \"\"  # tswap: a-password:plain\n");

    [Fact]
    public void ExplicitKey()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "? password\n: Zq9-explicit\n");
        Assert.Equal(0, plan.Run.Exit);
        Assert.Equal([("converted", null)], Items(plan));
        Assert.Equal("? password\n: \"\"  # tswap: a-password:plain\n", Rewritten(plan));
    }

    [Fact]
    public void CrLf_Bom() => Rewrites("\uFEFFpassword: Zq9-bom\r\n", "\uFEFFpassword: \"\"  # tswap: a-password:plain\r\n");

    [Fact]
    public void SingleWithBreak()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "password: 'x\n\n  y'\n");
        Assert.Equal([("left-in-place", ItemReasons.StyleNotExact)], Items(plan));
        Assert.Empty(plan.Result!.Rewrites);
        Assert.Single(plan.Result.Records);
        Assert.Equal(3, plan.Run.Exit);
        Assert.Contains("Its quoting or type can't be written back exactly. Move it out by hand", plan.Run.Out);
    }

    [Fact]
    public void PlainMerge()
    {
        using var f = new ScanFixture();
        var calls = 0;
        ExtractPlan.FillForTests = (text, starts, lookup) =>
        {
            calls++;
            return MarkerFill.FillInserted(text, starts, lookup);
        };
        try
        {
            var plan = Scan(f, "password: <<\ntoken: =\n");
            Assert.Equal([("left-in-place", ItemReasons.StyleNotExact), ("left-in-place", ItemReasons.StyleNotExact)], Items(plan));
            Assert.All(plan.Result!.Records, r => Assert.DoesNotContain(r.Edits, e => e.Name == FieldRules.PlainTypeField));
            Assert.Equal(2, plan.Result.Records.Count);
            Assert.Equal(0, calls);
        }
        finally
        {
            ExtractPlan.FillForTests = null;
        }
    }

    [Fact]
    public void NumberShapedStr()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "password: 1,000\n");
        Assert.Equal([("left-in-place", ItemReasons.StyleNotExact)], Items(plan));
    }

    [Fact]
    public void Trial_NonStyleException()
    {
        using var f = new ScanFixture();
        ExtractPlan.FillForTests = (_, _, _) => throw new Exception("Secret 'a-password' not found (line 1)");
        try
        {
            var plan = Scan(f, "password: Zq9-trial\n");
            Assert.Equal(1, plan.Run.Exit);
            Assert.Equal("", plan.Run.Out);
            Assert.Contains(ExtractPlan.VerifyFailed("a.yaml"), plan.Run.Err);
            Assert.DoesNotContain("style-not-exact", plan.Run.Err);
        }
        finally
        {
            ExtractPlan.FillForTests = null;
        }
    }

    [Fact]
    public void Trial_NoCulprit()
    {
        using var f = new ScanFixture();
        var calls = 0;
        ExtractPlan.FillForTests = (text, starts, lookup) =>
        {
            calls++;
            if (starts.Count > 1)
                throw new MarkerStyleException("style");
            return MarkerFill.FillInserted(text, starts, lookup);
        };
        try
        {
            var plan = Scan(f, "password: Zq9-one\ntoken: Zq9-two\n");
            Assert.Equal(1, plan.Run.Exit);
            Assert.Contains(ExtractPlan.VerifyFailed("a.yaml"), plan.Run.Err);
            // Each of the two runs (text, json): at most 2 whole fills and one per candidate.
            Assert.InRange(calls, 1, 2 * (2 + 2));
        }
        finally
        {
            ExtractPlan.FillForTests = null;
        }
    }

    [Fact]
    public void Trial_TooLong()
    {
        using var f = new ScanFixture();
        // Comments bring the file to just under MarkerFill.MaxLength; the markers are longer than the values they replace.
        var body = "password: Zq9-long\ntoken: Zq9-long-2\n";
        var line = "# " + new string('c', 1000) + "\n";
        var filler = string.Concat(Enumerable.Repeat(line, (MarkerFill.MaxLength - body.Length - 10) / line.Length));
        filler += "#" + new string('c', MarkerFill.MaxLength - body.Length - filler.Length - 2) + "\n";
        Assert.Equal(MarkerFill.MaxLength, filler.Length + body.Length);
        var plan = Scan(f, filler + body);
        Assert.Equal([("left-in-place", ItemReasons.StyleNotExact), ("left-in-place", ItemReasons.StyleNotExact)], Items(plan));
        Assert.Empty(plan.Result!.Rewrites);
        Assert.Equal(2, plan.Result.Records.Count);
        Assert.Contains("Written back with markers, the file would be over 4 MiB, the largest file tswap fills.", plan.Run.Out);
    }

    [Fact]
    public void CommentOnEditedLine() => Rewrites("password: Zq9-c  # c\n", "password: \"\"  # tswap: a-password:plain  # c\n");

    [Fact]
    public void CommentOneSpace() => Rewrites("password: Zq9-c # c\n", "password: \"\"  # tswap: a-password:plain # c\n");

    [Fact]
    public void CommentAfterTab() => Rewrites("password: Zq9-c\t# c\n", "password: \"\"  # tswap: a-password:plain\t# c\n");

    [Fact]
    public void TrailingBlanks() => Rewrites("password: Zq9-c   \n", "password: \"\"  # tswap: a-password:plain   \n");

    [Fact]
    public void OneFailsOthersConvert()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "password: Zq9-first\ntoken: 'x\n\n  y'\nsecret: Zq9-third\n");
        Assert.Equal([("converted", null), ("left-in-place", ItemReasons.StyleNotExact), ("converted", null)], Items(plan));
        Assert.Equal("password: \"\"  # tswap: a-password:plain\ntoken: 'x\n\n  y'\nsecret: \"\"  # tswap: a-secret:plain\n", Rewritten(plan));
    }

    [Fact]
    public void ExistingMarkerUntouched()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-old-value", "ingest", "db-pass");
        var plan = Scan(f, "old: \"\"  # tswap: db-pass\npassword: Zq9-new\n");
        Assert.Equal("old: \"\"  # tswap: db-pass\npassword: \"\"  # tswap: a-password:plain\n", Rewritten(plan));
    }

    [Fact]
    public void MalformedExistingMarker()
    {
        using var f = new ScanFixture();
        var plan = Scan(f, "x: \"\"  # tswap: n:bogus\npassword: Zq9-new\n");
        Assert.Equal(0, plan.Run.Exit);
        Assert.Equal("x: \"\"  # tswap: n:bogus\npassword: \"\"  # tswap: a-password:plain\n", Rewritten(plan));
    }

    [Fact]
    public void Verify_A_Fails()
    {
        using var f = new ScanFixture();
        var path = Path.Combine(f.Root, "a.yaml");
        ExtractPlan.EditsForTests = edits => edits[0] = edits[0] with { Removed = "Zq9-corrupted" };
        try
        {
            var plan = Scan(f, "password: Zq9-verify\n");
            Assert.Equal(1, plan.Run.Exit);
            Assert.Contains(ExtractPlan.VerifyFailed("a.yaml"), plan.Run.Err);
            Assert.Equal("password: Zq9-verify\n", File.ReadAllText(path));
            ExtractVaultTests.NoValue(plan.Run, "verify a", "Zq9-verify", "Zq9-corrupted");
        }
        finally
        {
            ExtractPlan.EditsForTests = null;
        }
    }

    [Fact]
    public void Verify_B_Fails()
    {
        using var f = new ScanFixture();
        // An untouched scalar's style changed in the rewritten text (its span put back as a quoted value).
        ExtractPlan.RewrittenForTests = text => text.Replace("b: 1", "b: '1'");
        try
        {
            var plan = Scan(f, "password: Zq9-verify\nb: 1\n");
            Assert.Equal(1, plan.Run.Exit);
            Assert.Contains(ExtractPlan.VerifyFailed("a.yaml"), plan.Run.Err);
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
            var plan = Scan(f, "password: Zq9-verify\n");
            Assert.Equal(1, plan.Run.Exit);
            Assert.Contains(ExtractPlan.VerifyFailed("a.yaml"), plan.Run.Err);
        }
        finally
        {
            ExtractPlan.LookupForTests = null;
        }
    }

    /// <summary>A lookup that returns another value for every token (D9 (c) must see the difference).</summary>
    private sealed class OtherValue(ISecretLookup inner) : ISecretLookup
    {
        public bool Contains(string name) => inner.Contains(name);
        public bool HasPreviousValue(string name) => inner.HasPreviousValue(name);
        public bool IsBurnedToken(string token) => false;
        public string ResolveToken(string token, string? where = null) => "Zq9-another";
        public void ThrowIfUnreadable(string name) { }
        public string? FieldValue(string name, string field) => inner.FieldValue(name, field);
    }

    [Fact]
    public void VerifyFailed_Message()
    {
        Assert.Equal("extract's plan for a?.yaml didn't verify, so nothing was written (a tswap bug). Please report it at " +
            "https://github.com/stevedcc/TokenSwap/issues without the file: it holds secrets.", ExtractPlan.VerifyFailed("a\u001b.yaml"));
    }

    /// <summary>T72b's resolvers as they were (the oracle): the regexes copied from PlainScalarTypes at T72b.</summary>
    private static class Before
    {
        private const System.Text.RegularExpressions.RegexOptions O = System.Text.RegularExpressions.RegexOptions.CultureInvariant;
        private static System.Text.RegularExpressions.Regex R(string p) => new(p, O);
        private static readonly System.Text.RegularExpressions.Regex Null12 = R(@"\A(?:null|Null|NULL|~)?\z");
        private static readonly System.Text.RegularExpressions.Regex Bool12 = R(@"\A(?:true|True|TRUE|false|False|FALSE)\z");
        private static readonly System.Text.RegularExpressions.Regex Int12 = R(@"\A(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)\z");
        private static readonly System.Text.RegularExpressions.Regex Float12 =
            R(@"\A(?:[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?|[-+]?(?:\.inf|\.Inf|\.INF)|\.nan|\.NaN|\.NAN)\z");
        private static readonly System.Text.RegularExpressions.Regex Null11 = R(@"\A(?:~|null|Null|NULL)?\z");
        private static readonly System.Text.RegularExpressions.Regex Bool11 =
            R(@"\A(?:y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)\z");
        private static readonly System.Text.RegularExpressions.Regex LeadingZero = R(@"\A[-+]?0[0-9]+\z");

        public static bool IsNullOrBool(string p) => Null12.IsMatch(p) || Bool12.IsMatch(p) || Null11.IsMatch(p) || Bool11.IsMatch(p);
        public static bool IsTyped(string p) => IsNullOrBool(p) || Int12.IsMatch(p) || Float12.IsMatch(p);
        public static bool IsLeadingZeroInteger(string p) => LeadingZero.IsMatch(p);
    }

    private static IEnumerable<string> SpecValues()
    {
        foreach (var text in new[] { Markers.YamlSpecExamples.Int, Markers.YamlSpecExamples.Float, Markers.YamlSpecExamples.Timestamp })
            foreach (var line in text.Split('\n'))
                if (line.IndexOf(": ", StringComparison.Ordinal) is var at and >= 0)
                    yield return line[(at + 2)..].Trim();
    }

    [Fact]
    public void Resolvers_Agree()
    {
        string[] extra =
        [
            "", "~", "null", "Null", "NULL", "true", "True", "y", "Yes", "on", "OFF", "0", "-0", "+12", "0o17", "0x1F", "0b101", "1_000",
            "1,000", "685.230_15e+03", "2001-12-14", "2001-12-14 21:59:43.10 -5", "2001-12-14t21:59:43.10-05:00", "1e5", "1E+5", ".5", "5.",
            "-.inf", ".NaN", ".nan", "0123", "+0123", "-01", "190:20:30", "<<", "=", "1.2.3", "v1", "abc", "0.", "00",
        ];
        var values = SpecValues().Concat(extra).Concat(EvilValues.Cases.Select(c => c.Value)).Distinct().ToList();
        foreach (var v in values)
        {
            Assert.True(Before.IsNullOrBool(v) == PlainScalarTypes.IsNullOrBool(v), "IsNullOrBool differs on a corpus value");
            Assert.True(Before.IsTyped(v) == PlainScalarTypes.IsTyped(v), "IsTyped differs on a corpus value");
            Assert.True(Before.IsLeadingZeroInteger(v) == PlainScalarTypes.IsLeadingZeroInteger(v), "IsLeadingZeroInteger differs on a corpus value");
        }
    }
}
