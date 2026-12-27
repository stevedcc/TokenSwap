using System.Text.RegularExpressions;
using SecretLocator;
using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// tswap's own rules for the SecretLocator library (<see cref="ExtractRules"/>): its markers and the longest value its
/// vault takes. The library's side of both is in SecretLocator.Tests (SecretScanTests), with another host's references.
/// </summary>
public class ExtractRulesTests
{
    private static readonly string Token = "ghp_" + "Ab3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5";

    private static LocatedScalar At(SecretScanResult r, string key) =>
        r.Scalars.Single(s => !s.Scalar.IsKey && s.Scalar.Path.Segment is { } segment && segment.Text == key);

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

    [Fact]
    public void TheDefaultMaxValueLength_IsTswaps() =>
        Assert.Equal((Validation.MaxIngestedLength, Validation.MaxIngestedLength), (new DetectionRules().MaxValueLength, ExtractRules.BuiltIn.MaxValueLength));

    private static (ItemAction, string?) Outcome(string text, InputFormat format, DetectionRules rules)
    {
        var j = At(SecretScan.Judge(text, format, rules), "password").Judgement;
        return (j.Action, j.Reason);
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
