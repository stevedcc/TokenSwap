using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Stage B of docs/design/2026-12-secretlocator-plan.md, cut B7: a value equal to one the run stores, or to one the host
/// holds, is judged again. tswap's own use of it is pinned by RuleFTests, ShortRepeatTests and the harness.
/// </summary>
public class RunScanTests
{
    private const string Secret = "Xk29fLq81mZ";

    private static List<RunScalar> Run(DetectionRules rules, params string[] yamls) =>
        [.. yamls.SelectMany(y => SecretScan.Judge(y, InputFormat.Yaml, rules).Scalars)
            .Select(s => new RunScalar(s.Scalar, s.Context, rules, s.Judgement))];

    private static RunScalar At(List<RunScalar> run, string key) =>
        run.Single(s => !s.Scalar.IsKey && s.Scalar.Path.Segment is { } segment && segment.Text == key);

    [Fact]
    public void AValueStoredInAnotherText_IsARepeat_WithItsReference()
    {
        var run = Run(DetectionRules.BuiltIn, $"note: {Secret}\n", $"password: {Secret}\n");
        Assert.Equal(ItemAction.None, At(run, "note").Judgement.Action);
        RunScan.JudgeRepeats(run, _ => null);
        var note = At(run, "note");
        Assert.True(note.Judgement.Stored);
        Assert.True(note.Judgement.Hits.HasFlag(RuleHits.F));
        Assert.True(note.PureRepeat);
        Assert.Same(At(run, "password"), note.EqualTo);
        Assert.Null(note.EqualToHost);
    }

    /// <summary>The one scalar storing a value is no repeat of itself.</summary>
    [Fact]
    public void AValueStoredOnce_IsNoRepeat()
    {
        var run = Run(DetectionRules.BuiltIn, $"password: {Secret}\nnote: other\n");
        RunScan.JudgeRepeats(run, _ => null);
        Assert.All(run, s => Assert.False(s.Judgement.Hits.HasFlag(RuleHits.F)));
        Assert.All(run, s => Assert.True(s.EqualTo is null && s.EqualToHost is null && !s.PureRepeat));
    }

    [Fact]
    public void AValueTheHostHolds_IsARepeat_WithTheHostsName()
    {
        var run = Run(DetectionRules.BuiltIn, $"note: {Secret}\n");
        RunScan.JudgeRepeats(run, v => v == Secret ? "db-password" : null);
        var note = At(run, "note");
        Assert.True(note.Judgement.Stored && note.PureRepeat);
        Assert.Null(note.EqualTo);
        Assert.Equal("db-password", note.EqualToHost);
    }

    /// <summary>A key holding a stored value is judged again too, and the pass adds no new value.</summary>
    [Fact]
    public void AKeyEqualToAStoredValue_IsAnItem()
    {
        var run = Run(DetectionRules.BuiltIn, $"password: {Secret}\n{Secret}: 1\n");
        RunScan.JudgeRepeats(run, _ => null);
        Assert.Equal((ItemAction.LeftInPlace, ItemReasons.Key), run.Where(s => s.Scalar.IsKey && s.Scalar.Value == Secret)
            .Select(s => (s.Judgement.Action, s.Judgement.Reason)).Single());
    }

    /// <summary>A Kubernetes Secret's value is compared decoded, unless its decoding is over the host's length.</summary>
    [Theory]
    [InlineData(11, true)]
    [InlineData(10, false)]
    public void AKubernetesSecretsValue_IsComparedDecoded(int max, bool repeat)
    {
        var rules = DetectionRules.BuiltIn with { MaxValueLength = max };
        var data = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Secret));
        var run = Run(rules, $"kind: Secret\ndata:\n  key: {data}\n");
        var asked = new List<string>();
        RunScan.JudgeRepeats(run, v => { asked.Add(v); return null; });
        Assert.Equal(repeat, asked.Contains(Secret));
        Assert.Equal(!repeat, asked.Contains(data));
    }

    /// <summary>A value without its context is refused where it is made, not in the pass; a key needs none.</summary>
    [Fact]
    public void AValueWithoutItsContext_IsRefused()
    {
        var run = Run(DetectionRules.BuiltIn, $"password: {Secret}\n");
        var value = run.Single(s => !s.Scalar.IsKey);
        Assert.Throws<ArgumentNullException>("context", () => new RunScalar(value.Scalar, null, value.Rules, value.Judgement));
        var key = run.Single(s => s.Scalar.IsKey);
        Assert.Null(new RunScalar(key.Scalar, null, key.Rules, key.Judgement).Context);
    }

    [Fact]
    public void ToString_PrintsNoText() =>
        Assert.All(Run(DetectionRules.BuiltIn, $"password: {Secret}\n"), s =>
            Assert.False(s.ToString().Contains(Secret, StringComparison.Ordinal) || s.ToString().Contains("password", StringComparison.Ordinal), "a text is printed"));
}
