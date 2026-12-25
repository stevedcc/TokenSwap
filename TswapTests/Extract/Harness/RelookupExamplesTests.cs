using TswapCore.Extract;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6b-3 (#580), item 1: hand-built runs, frozen against live, for the passes' re-lookups the default corpus reaches
/// rarely or never (the generator is not changed: a new run shifts every random run's seed). Each run is checked by the
/// differential (projections and <c>--json</c>) and shows the case it is for in the live judgement, so a break of the row
/// it is for fails here: the revived row below the duration silencer, the built-in exclusion's chosen cell, the chosen
/// row's cause-clearing, the env-name row.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class RelookupExamplesTests(ITestOutputHelper output)
{
    private int _id;

    private GenScalar S(string text, GenStyle style = GenStyle.Plain) => new() { Id = ++_id, Text = text, Style = style };

    private GenEntry E(string key, string text, GenStyle style = GenStyle.Plain) => new() { KeyId = ++_id, Key = key, Value = S(text, style) };

    private GenEntry E(string key, GenNode value) => new() { KeyId = ++_id, Key = key, Value = value };

    private GenEntry M(string key, params GenEntry[] entries) => new() { KeyId = ++_id, Key = key, Value = new GenMap { Entries = [.. entries] } };

    private static GenFile F(string name, params GenEntry[] entries) =>
        new() { Name = name, Format = GenFormat.Yaml, Docs = [new GenDoc { Root = new GenMap { Entries = [.. entries] } }] };

    /// <summary>
    /// Checks <paramref name="run"/> frozen against live (no difference, <c>--json</c> included) and returns the live
    /// judgement of the value scalar whose model id is <paramref name="id"/>.
    /// </summary>
    private Judgement Check(GenRun run, int id, string judged)
    {
        using var ws = new HarnessWorkspace();
        var diff = Differential.Check(TodayPipeline.Instance, FrozenPipeline.Instance, ws, run, json: true, out _);
        output.WriteLine(run.Describe());
        Assert.True(diff.Count == 0, "frozen and live differ:\n" + string.Join("\n", diff));
        var m = ws.Write(run);
        using var vault = new SimVault(run.Vault);
        var outcome = HarnessRunner.Scan(TodayPipeline.Instance, ws, m, vault);
        var j = Assert.Single(outcome.Judged.SelectMany(f => f.Scalars.Select(j => (f, j))),
            x => !x.j.MemberOnly && !x.j.Scalar.IsKey && m.Files[x.f.Entry.FullPath].Rendered.IdAt(x.j.Scalar.Start, comment: false) == id).j;
        Assert.Equal(judged, Projection.Judged(j.Judgement));
        return j.Judgement;
    }

    /// <summary>
    /// A setting whose value is a duration, revived through its key path (its parent key is a vault value: a short
    /// duration can't hold a reviving value, which is 8 characters or longer), is converted, not duration-silenced.
    /// </summary>
    [Fact]
    public void ARevivedDurationSetting_IsConverted_AsFrozen()
    {
        var ttl = S("30s");
        var run = new GenRun
        {
            Seed = 1, Label = "revived duration",
            Files = [F("f0.yaml", M("Zq9revivekey", E("password_ttl", ttl)))],
            Vault = [new GenVaultEntry("parent-key", "Zq9revivekey", GenVaultKind.Current, "")],
        };
        var j = Check(run, ttl.Id,
            "hits=K row=None cell=Converted action=Converted reason=- cause=False silencer=- setting=False stored-outcome=-");
        Assert.Equal(ItemAction.Converted, j.Action);
        Assert.Equal(RuleHits.K, j.Hits);
    }

    /// <summary>A value chosen with <c>--convert</c> by location under a built-in key exclusion is converted.</summary>
    [UnixFact("--convert by full location is POSIX-only (#593)")]
    public void AChosenValue_UnderABuiltInExclusion_IsConverted_AsFrozen()
    {
        var value = S("Zq9chosenvalue");
        var run = new GenRun
        {
            Seed = 1, Label = "chosen under a built-in exclusion",
            Files = [F("f0.yaml", E("password_name", value))],
            Convert = new GenConvert { Kind = GenConvertKind.Locations, Scalars = [value.Id] },
        };
        var j = Check(run, value.Id,
            "hits=K, Chosen row=BuiltInExclusion cell=Converted action=Converted reason=- cause=False silencer=- setting=False stored-outcome=-");
        Assert.Equal(ItemAction.Converted, j.Action);
        Assert.Equal(TableRow.BuiltInExclusion, j.Row);
        Assert.True(j.Hits.HasFlag(RuleHits.Chosen), j.ToString());
    }

    /// <summary>
    /// A value chosen with <c>--convert</c> whose only other hit is a capability URL (suspicious under an operator key
    /// exclusion, so not stored before the choice) is converted with no capability-url cause.
    /// </summary>
    [UnixFact("--convert by full location is POSIX-only (#593)")]
    public void AChosenCapabilityUrl_HasNoCause_AsFrozen()
    {
        var value = S("https://hooks.slack.com/services/T0000/B0000/Zq9aaaaaaaaaaaa");
        var run = new GenRun
        {
            Seed = 1, Label = "chosen capability url",
            Files = [F("f0.yaml", E("hook_widget", value))],
            Operator = new GenRules { ExcludeKeys = ["widget"] },
            Convert = new GenConvert { Kind = GenConvertKind.Locations, Scalars = [value.Id] },
        };
        var j = Check(run, value.Id,
            "hits=CapabilityUrl, Chosen row=OperatorExclusion cell=Converted action=Converted reason=- cause=False silencer=- setting=False stored-outcome=-");
        Assert.Equal(ItemAction.Converted, j.Action);
        Assert.Equal(RuleHits.CapabilityUrl | RuleHits.Chosen, j.Hits);
        Assert.Equal(TableRow.OperatorExclusion, j.Row);
        Assert.False(j.CapabilityUrlCause);
    }

    /// <summary>A converted split env value whose name holds a value the vault stores is left in place (<c>position</c>).</summary>
    [Fact]
    public void ASplitEnvValue_WhoseNameTheVaultHolds_IsLeftInPlace_AsFrozen()
    {
        var entry = S("DB_PASSWORD=Zq9envsecretvalue");
        var run = new GenRun
        {
            Seed = 1, Label = "env name known",
            Files = [F("compose.yaml", M("services", M("app", E("environment", new GenSeq { Items = [entry] }))))],
            Vault = [new GenVaultEntry("env-name", "DB_PASSWORD", GenVaultKind.Current, "")],
        };
        var j = Check(run, entry.Id,
            "hits=K row=None cell=Converted action=LeftInPlace reason=position cause=False silencer=- setting=False stored-outcome=-");
        Assert.Equal(ItemAction.LeftInPlace, j.Action);
        Assert.Equal(ItemReasons.Position, j.Reason);
        // Without the vault's value the same entry is converted: the env-name check left it in place.
        run.Vault = [];
        Check(run, entry.Id, "hits=K row=None cell=Converted action=Converted reason=- cause=False silencer=- setting=False stored-outcome=-");
    }
}
