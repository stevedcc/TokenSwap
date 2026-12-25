using System.Text;
using System.Text.RegularExpressions;
using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Stage B of docs/design/2026-12-secretlocator-plan.md: the detection's entry point (cut B6), and what its host supplies
/// with the rules, its own references (B2) and the longest value it stores (B3).
/// </summary>
public class SecretScanTests
{
    private static readonly string Token = "ghp_" + "Ab3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5";

    private static LocatedScalar At(SecretScanResult r, string key) =>
        r.Scalars.Single(s => !s.Scalar.IsKey && s.Scalar.Path.Segment is { } segment && segment.Text == key);

    [Theory]
    [InlineData(InputFormat.Yaml, "db:\n  password: Xk29fLq81mZ\n  port: 5432\n")]
    [InlineData(InputFormat.Json, "{\"db\": {\"password\": \"Xk29fLq81mZ\", \"port\": 5432}}")]
    public void ATextAndItsBytes_GiveTheSameJudgements(InputFormat format, string text)
    {
        var fromText = SecretScan.Judge(text, format, DetectionRules.BuiltIn);
        var fromBytes = SecretScan.Judge(Encoding.UTF8.GetBytes(text), format, DetectionRules.BuiltIn);
        Assert.Null(fromText.Failure);
        Assert.Equal(ItemAction.Converted, At(fromText, "password").Judgement.Action);
        Assert.Equal(ItemAction.None, At(fromText, "port").Judgement.Action);
        Assert.Equal(fromText.Scalars.Select(s => (s.Scalar.Start, s.Scalar.End, s.Judgement, s.Duplicate)),
            fromBytes.Scalars.Select(s => (s.Scalar.Start, s.Scalar.End, s.Judgement, s.Duplicate)));
    }

    [Theory]
    [InlineData(InputFormat.Yaml, "a: [1\n")]
    [InlineData(InputFormat.Json, "{\"a\": ")]
    public void ATextThatDoesNotParse_IsAFailure_WithNothingJudged(InputFormat format, string text)
    {
        var r = SecretScan.Judge(text, format, DetectionRules.BuiltIn);
        Assert.Equal("parse-error", r.Failure?.Reason);
        Assert.Empty(r.Scalars);
        Assert.Empty(r.Comments);
    }

    [Theory]
    [InlineData(InputFormat.Yaml)]
    [InlineData(InputFormat.Json)]
    public void BytesThatAreNotUtf8_AreAParseError(InputFormat format) =>
        Assert.Equal("parse-error", SecretScan.Judge([(byte)'"', 0xC3, 0x28, (byte)'"'], format, DetectionRules.BuiltIn).Failure?.Reason);

    [Fact]
    public void AJsonTextWithHalfASurrogatePair_IsAParseError_NotASubstitutedValue() =>
        Assert.Equal("parse-error", SecretScan.Judge("{\"password\": \"a\uD800b\"}", InputFormat.Json, DetectionRules.BuiltIn).Failure?.Reason);

    [Fact]
    public void Duplicates_InnerTexts_AndComments_AreReturned()
    {
        var yaml = $"password: one1Xk29f\npassword: two2Xk29f\n# {Token}\n# an ordinary comment\nconfig: |\n  user = app\n  password = Xk29fLq81mZ\n  token = root\n";
        var r = SecretScan.Judge(yaml, InputFormat.Yaml, DetectionRules.BuiltIn);
        Assert.Equal([1, 2], r.Scalars.Where(s => !s.Scalar.IsKey && s.Scalar.Path.Segment is { Text: "password" }).Select(s => s.Duplicate));
        var block = At(r, "config");
        Assert.Equal((ItemAction.Suspicious, EmbeddedConfig.Reason), (block.Judgement.Action, block.Judgement.Reason));
        Assert.Contains(new InnerText("Xk29fLq81mZ", false), block.InnerTexts);
        Assert.Contains(new InnerText("root", true), block.InnerTexts);
        Assert.Equal(3, Assert.Single(r.Comments).Comment.Line);
    }

    /// <summary>No result type prints a value, a key or a comment.</summary>
    [Fact]
    public void ToString_PrintsNoText()
    {
        var r = SecretScan.Judge($"password: Xk29fLq81mZ\n# {Token}\nconfig: |\n  a = b\n  password = Zq81mXk29fL\n", InputFormat.Yaml, DetectionRules.BuiltIn);
        var printed = string.Join("\n", [r.ToString(), .. r.Scalars.Select(s => s.ToString()), .. r.Comments.Select(c => c.ToString()),
            .. r.Scalars.SelectMany(s => s.InnerTexts).Select(i => i.ToString())]);
        Assert.NotEmpty(r.Comments);
        Assert.NotEmpty(At(r, "config").InnerTexts);
        foreach (var text in new[] { "Xk29fLq81mZ", "Zq81mXk29fL", Token, "password", "config" })
            Assert.False(printed.Contains(text, StringComparison.Ordinal), "a result type's ToString prints a text");
    }

    // ------------------------------------------------------------------ B2: the host's references

    /// <summary>tswap's markers, seen by each of the three questions; and by none of them for a host without references.</summary>
    [Fact]
    public void AMarkerOnTheLine_IsTheHostsToKnow()
    {
        const string yaml = "password: Xk29fLq81mZ # tswap: db-password\n";
        Assert.Equal((ItemAction.LeftInPlace, ItemReasons.MarkerText), Outcome(yaml, InputFormat.Yaml, ExtractRules.BuiltIn));
        Assert.Equal((ItemAction.Converted, null), Outcome(yaml, InputFormat.Yaml, DetectionRules.BuiltIn));
    }

    [Fact]
    public void AMarkerAsAJsonValue_IsTheHostsToKnow()
    {
        const string json = "{\"password\": \"# tswap: db-password:json\"}";
        Assert.Equal((ItemAction.None, null), Outcome(json, InputFormat.Json, ExtractRules.BuiltIn));
        Assert.Equal((ItemAction.Converted, null), Outcome(json, InputFormat.Json, DetectionRules.BuiltIn));
    }

    [Theory]
    [InlineData("db-password", false)]
    [InlineData("{token}", true)]
    public void AHostsReferenceInAComment_IsCutOff_ItsNameJudgedByShape(string name, bool suspicious)
    {
        var rules = DetectionRules.BuiltIn with { References = new Angled() };
        var text = $"# <<{name.Replace("{token}", Token, StringComparison.Ordinal)}>>\na: 1\n";
        Assert.Equal(suspicious, SecretScan.Judge(text, InputFormat.Yaml, rules).Comments.Count == 1);
    }

    /// <summary>What follows the reference is still judged, at its place in the comment.</summary>
    [Fact]
    public void ASecretAfterAHostsReference_IsStillFound_AtItsPlace()
    {
        var yaml = $"# <<name>> {Token}\na: 1\n";
        var located = Assert.Single(SecretScan.Judge(yaml, InputFormat.Yaml, DetectionRules.BuiltIn with { References = new Angled() }).Comments);
        Assert.Contains(located.Judgement.Matches, m => located.Comment.Text[m.Start..m.End] == Token);
    }

    /// <summary>Another host's references: <c>&lt;&lt;name&gt;&gt;</c>.</summary>
    private sealed class Angled : HostReferences
    {
        private static readonly Regex Reference = new(@"\A\s*<<(?<name>[^>]+)>>", RegexOptions.CultureInvariant);

        public override bool IsWholeValue(string value) => Reference.Match(value) is { Success: true } m && m.Length == value.Length;
        public override bool IsOnLine(ReadOnlySpan<char> line) => line.Contains("<<", StringComparison.Ordinal);
        public override HostReferencePrefix? AtCommentStart(string comment) =>
            Reference.Match(comment) is { Success: true } m ? new(m.Groups["name"].Index, m.Groups["name"].Length, m.Length) : null;
    }

    // ------------------------------------------------------------------ B3: the longest value

    [Fact]
    public void TheDefaultMaxValueLength_IsTswaps() =>
        Assert.Equal((Validation.MaxIngestedLength, Validation.MaxIngestedLength), (new DetectionRules().MaxValueLength, ExtractRules.BuiltIn.MaxValueLength));

    [Theory]
    [InlineData(11, ItemAction.Converted, null)]
    [InlineData(10, ItemAction.LeftInPlace, ItemReasons.NotStorable)]
    public void AValueOverTheHostsLength_IsNotStorable(int max, ItemAction action, string? reason) =>
        Assert.Equal((action, reason), Outcome("password: Xk29fLq81mZ\n", InputFormat.Yaml, DetectionRules.BuiltIn with { MaxValueLength = max }));

    private static (ItemAction, string?) Outcome(string text, InputFormat format, DetectionRules rules)
    {
        var j = At(SecretScan.Judge(text, format, rules), "password").Judgement;
        return (j.Action, j.Reason);
    }

    // ------------------------------------------------------------------ tswap's rules

    /// <summary>
    /// <see cref="DetectionRules.BuiltIn"/> knows no tswap marker, so a rule set of tswap's made from it (or from nothing)
    /// would judge tswap's own markers as text. Only <see cref="ExtractRules"/> may start there.
    /// </summary>
    [Fact]
    public void TswapMakesItsRules_FromExtractRulesOnly()
    {
        var root = Docs.MarkdownLinks.RepoRoot();
        var made = new Regex(@"\bnew DetectionRules\b(?!\w)|\bDetectionRules\.BuiltIn\b", RegexOptions.CultureInvariant);
        var found = ProductSource.Files(root).Select(f => Path.GetRelativePath(root, f).Replace('\\', '/'))
            .Where(f => !f.StartsWith("SecretLocator/", StringComparison.Ordinal))
            .Where(f => File.ReadLines(Path.Combine(root, f)).Any(l => !l.TrimStart().StartsWith("//", StringComparison.Ordinal) && made.IsMatch(l)));
        Assert.Equal(["TswapCore/Extract/ExtractRules.cs"], found);
        Assert.IsType<TswapMarkers>(ExtractRules.BuiltIn.References);
    }
}
