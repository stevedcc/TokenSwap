using System.Text;
using System.Text.RegularExpressions;
using SecretLocator;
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
    [InlineData(InputFormat.Yaml, "\uFEFFdb:\n  password: Xk29fLq81mZ\n  port: 5432\n")]
    [InlineData(InputFormat.Json, "\uFEFF{\"db\": {\"password\": \"Xk29fLq81mZ\", \"port\": 5432}}")]
    public void ATextAndItsBytes_GiveTheSameJudgements(InputFormat format, string text)
    {
        var fromText = SecretScan.Judge(text, format, DetectionRules.BuiltIn);
        var fromBytes = SecretScan.Judge(Encoding.UTF8.GetBytes(text), format, DetectionRules.BuiltIn);
        Assert.Null(fromText.Failure);
        Assert.Equal(ItemAction.Converted, At(fromText, "password").Judgement.Action);
        Assert.Equal(ItemAction.None, At(fromText, "port").Judgement.Action);
        // A BOM is one character of the text and three bytes; a YAML text's bytes are positioned by the decoded text.
        var shift = format is InputFormat.Json && text[0] == '\uFEFF' ? 2 : 0;
        Assert.Equal(fromText.Scalars.Select(s => (s.Scalar.Start + shift, s.Scalar.End + shift, s.Judgement, s.Duplicate)),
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

    /// <summary>Given a text, JSON's positions index it, not its UTF-8 form: a BOM, two-, three- and four-byte characters before, between and in the values.</summary>
    [Theory]
    [InlineData("{\"k\": \"\u00e9\u00e9\", \"password\": \"Xk29fLq81mZ\"}", "\"Xk29fLq81mZ\"")]
    [InlineData("\uFEFF{\"\u20ac\": [\"\U0001F511\"], \"password\": \"Xk\u00e929\U0001F511fLq81mZ\", \"z\": \"\u00e9\"}", "\"Xk\u00e929\U0001F511fLq81mZ\"")]
    [InlineData("{\"k\": \"plain\", \"password\": \"Xk29fLq81mZ\"}", "\"Xk29fLq81mZ\"")]
    public void AJsonTextsPositions_IndexTheText_AndItsBytesPositionsTheBytes(string text, string raw)
    {
        var fromText = At(SecretScan.Judge(text, InputFormat.Json, DetectionRules.BuiltIn), "password");
        Assert.Equal(raw, text[fromText.Scalar.Start..fromText.Scalar.End]);
        var utf8 = Encoding.UTF8.GetBytes(text);
        var fromBytes = At(SecretScan.Judge(utf8, InputFormat.Json, DetectionRules.BuiltIn), "password");
        Assert.Equal(raw, Encoding.UTF8.GetString(utf8.AsSpan(fromBytes.Scalar.Start..fromBytes.Scalar.End)));
        Assert.Equal(fromBytes.Judgement, fromText.Judgement);
    }

    /// <summary>Stage C: the entry point for a host that needs the read too gives what the text's own gives.</summary>
    [Fact]
    public void ATextTheHostRead_IsJudgedAsTheTextIs()
    {
        const string text = "password: Xk29fLq81mZ\nenvironment:\n  - DB_PASSWORD=Xk29fLq81mZ\n";
        var whole = SecretScan.Judge(text, InputFormat.Yaml, DetectionRules.BuiltIn);
        var read = SecretScan.Judge(YamlScalarReader.Read(text), InputFormat.Yaml, text, DetectionRules.BuiltIn);
        Assert.Equal(whole.Scalars.Select(s => (s.Scalar.Start, s.Judgement, s.Duplicate)), read.Scalars.Select(s => (s.Scalar.Start, s.Judgement, s.Duplicate)));
        Assert.Contains(read.Scalars, s => s.Judgement.Stored);
    }

    [Fact]
    public void AYamlRead_NeedsItsText_UnlessItFailed()
    {
        Assert.Throws<ArgumentNullException>(() => SecretScan.Judge(YamlScalarReader.Read("a: b\n"), InputFormat.Yaml, null, DetectionRules.BuiltIn));
        Assert.Equal(FailureReasons.ParseError, SecretScan.Judge(YamlScalarReader.Read("}\n"), InputFormat.Yaml, null, DetectionRules.BuiltIn).Failure!.Reason);
    }

    /// <summary>A text beside a JSON read would judge its comments by the wrong positions: this one's key header went unseen.</summary>
    [Fact]
    public void AJsonRead_RefusesAText()
    {
        var read = JsonScalarReader.Read("{\n// -----BEGIN PRIVATE KEY-----\n\"a\": \"b\"\n}\n"u8);
        Assert.Single(SecretScan.Judge(read, InputFormat.Json, null, DetectionRules.BuiltIn).Comments);
        Assert.Throws<ArgumentException>(() => SecretScan.Judge(read, InputFormat.Json, "a: b\n", DetectionRules.BuiltIn));
        Assert.Throws<ArgumentException>(() => SecretScan.Judge(JsonScalarReader.Read("}"u8), InputFormat.Json, "a: b\n", DetectionRules.BuiltIn));
    }

    [Fact]
    public void AKey_HasNoDecision()
    {
        var key = YamlScalarReader.Read("password: x\n").Scalars.First(s => s.IsKey);
        Assert.Throws<ArgumentException>(() => Detection.Decide(key, new ScalarContext(InputFormat.Yaml, false, "password: x\n"), DetectionRules.BuiltIn));
    }

    [Fact]
    public void AnUnknownFormat_IsRefused()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => SecretScan.Judge("a: 1", (InputFormat)9, DetectionRules.BuiltIn));
        Assert.Throws<ArgumentOutOfRangeException>(() => SecretScan.Judge("a: 1"u8, (InputFormat)9, DetectionRules.BuiltIn));
    }

    [Fact]
    public void AYamlTextWithHalfASurrogatePair_IsReadAsItIs() =>
        Assert.Equal("a\uD800b", At(SecretScan.Judge("password: \"a\uD800b\"\n", InputFormat.Yaml, DetectionRules.BuiltIn), "password").Scalar.Value);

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

    /// <summary>
    /// tswap's own marker at a comment's start: a secret in its name or after it is found at its place in the comment.
    /// The generated runs never show this (they hold no marker).
    /// </summary>
    [Theory]
    [InlineData("# tswap: {token}\n")]
    [InlineData("#tswap:{token}:json\n")]
    [InlineData("#   tswap :  {token} trailing words\n")]
    [InlineData("# tswap: db-password {token}\n")]
    [InlineData("# tswap: db-password:b64:json  {token} trailing words\n")]
    public void ASecretInOrAfterTswapsMarker_IsFoundAtItsPlace(string comment)
    {
        var yaml = comment.Replace("{token}", Token, StringComparison.Ordinal) + "a: 1\n";
        var located = Assert.Single(SecretScan.Judge(yaml, InputFormat.Yaml, ExtractRules.BuiltIn).Comments);
        Assert.Equal([Token], located.Judgement.Matches.Select(m => located.Comment.Text[m.Start..m.End]));
        Assert.Equal([Token], located.Judgement.MatchTexts);
    }

    /// <summary>A secret straight after the marker's words (it can't be one of them: a word is lower-case) keeps its first character.</summary>
    [Fact]
    public void ASecretAttachedToTswapsMarker_IsFoundWhole()
    {
        var key = "AKIA" + "IOSFODNN7EXAMPLE";
        var located = Assert.Single(SecretScan.Judge($"# tswap: db-password:json{key}\na: 1\n", InputFormat.Yaml, ExtractRules.BuiltIn).Comments);
        Assert.Contains(key, located.Judgement.Matches.Select(m => located.Comment.Text[m.Start..m.End]));
    }

    /// <summary>A capability URL after tswap's marker is found at its place too.</summary>
    [Fact]
    public void ACapabilityUrlAfterTswapsMarker_IsFoundAtItsPlace()
    {
        var url = "https://hooks.slack.com/services/" + "T01ABCDEF/B01ABCDEF/" + "a1B2c3D4e5F6g7H8i9J0k1L2";
        var located = Assert.Single(SecretScan.Judge($"# tswap: db-password {url}\na: 1\n", InputFormat.Yaml, ExtractRules.BuiltIn).Comments);
        Assert.Contains(url, located.Judgement.Matches.Select(m => located.Comment.Text[m.Start..m.End]));
    }

    /// <summary>
    /// The check of <see cref="TswapMakesItsRules_FromExtractRulesOnly"/> sees the usual ways to write one, on one line; a
    /// <c>new()</c> whose type stands on another line it can't see.
    /// </summary>
    [Theory]
    [InlineData("var r = new DetectionRules { };", true)]
    [InlineData("var r = new SecretLocator.DetectionRules();", true)]
    [InlineData("DetectionRules rules = new() { };", true)]
    [InlineData("private static DetectionRules Rules { get; } = new();", true)]
    [InlineData("static DetectionRules Rules => new();", true)]
    [InlineData("static DetectionRules Make() => new();", true)]
    [InlineData("static DetectionRules Rules { get => new(); }", true)]
    [InlineData("var r = DetectionRules.BuiltIn;", true)]
    [InlineData("var d = new DetectionRulesDocument();", false)]
    [InlineData("var r = ExtractRules.BuiltIn;", false)]
    public void TheRulesCheck_SeesEveryStart(string line, bool made) => Assert.Equal(made, RulesMade.IsMatch(line));

    /// <summary>A host's spans that don't fit the comment are no reference: nothing throws, and the whole comment is judged.</summary>
    [Theory]
    [InlineData(-1, 2, 5)]
    [InlineData(2, -1, 5)]
    [InlineData(0, 0, -1)]
    [InlineData(0, 2, 1000)]
    [InlineData(4, 2, 5)]
    [InlineData(6, 0, 5)]
    [InlineData(1, int.MaxValue, 5)]
    public void AHostsReferenceThatDoesNotFit_IsNoReference(int nameStart, int nameLength, int length)
    {
        var rules = DetectionRules.BuiltIn with { References = new Fixed(new(nameStart, nameLength, length)) };
        var located = Assert.Single(SecretScan.Judge($"# {Token}\na: 1\n", InputFormat.Yaml, rules).Comments);
        Assert.Contains(located.Judgement.Matches, m => located.Comment.Text[m.Start..m.End] == Token);
    }

    private sealed class Fixed(HostReferencePrefix prefix) : HostReferences
    {
        public override bool IsWholeJsonString(string value) => false;
        public override bool IsOnLine(ReadOnlySpan<char> line) => false;
        public override HostReferencePrefix? AtCommentStart(string comment) => prefix;
    }

    /// <summary>Another host's references: <c>&lt;&lt;name&gt;&gt;</c>.</summary>
    private sealed class Angled : HostReferences
    {
        private static readonly Regex Reference = new(@"\A\s*<<(?<name>[^>]+)>>", RegexOptions.CultureInvariant);

        public override bool IsWholeJsonString(string value) => Reference.Match(value) is { Success: true } m && m.Length == value.Length;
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

    private static readonly Regex RulesMade = new Regex(@"\bnew\s+(?:[\w.]+\.)?DetectionRules\b|\bDetectionRules\??\s+\w+\s*(?:\([^)]*\)|\{[^}]*?)?[^;]*?=>?\s*new\s*\(|\bDetectionRules\.BuiltIn\b", RegexOptions.CultureInvariant);

    /// <summary>
    /// <see cref="DetectionRules.BuiltIn"/> knows no tswap marker, so a rule set of tswap's made from it (or from nothing)
    /// would judge tswap's own markers as text. Only <see cref="ExtractRules"/> may start there.
    /// </summary>
    [Fact]
    public void TswapMakesItsRules_FromExtractRulesOnly()
    {
        var root = Docs.MarkdownLinks.RepoRoot();
        var found = ProductSource.Files(root).Select(f => Path.GetRelativePath(root, f).Replace('\\', '/'))
            .Where(f => !f.StartsWith("SecretLocator/", StringComparison.Ordinal))
            .Where(f => File.ReadLines(Path.Combine(root, f)).Any(l => !l.TrimStart().StartsWith("//", StringComparison.Ordinal) && RulesMade.IsMatch(l)));
        Assert.Equal(["TswapCore/Extract/ExtractRules.cs"], found);
        Assert.IsType<TswapMarkers>(ExtractRules.BuiltIn.References);
    }
}
