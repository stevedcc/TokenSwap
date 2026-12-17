using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Final review GLM I5: each <see cref="Undecided"/> entry found by the reviewers, as a hand-built run that shows it today
/// and that its predicate recognises (so the entry's shrunk run is a fact, not a record of an old generator).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class UndecidedExamplesTests(ITestOutputHelper output)
{
    private int _id;

    private GenEntry E(string key, string text, GenStyle style = GenStyle.Plain, string kind = "") =>
        new() { KeyId = ++_id, Key = key, Value = new GenScalar { Id = ++_id, Text = text, Style = style, Kind = kind } };

    private GenEntry M(string key, params GenEntry[] entries) =>
        new() { KeyId = ++_id, Key = key, Value = new GenMap { Entries = [.. entries] } };

    private static GenFile F(string name, params GenDoc[] docs) =>
        new() { Name = name, Format = name.EndsWith(".json", StringComparison.Ordinal) ? GenFormat.Json : GenFormat.Yaml, Docs = [.. docs] };

    private static GenDoc D(params GenEntry[] entries) => new() { Root = new GenMap { Entries = [.. entries] } };

    private static List<Metamorphic.Difference> Compare(Rewrite rewrite, GenRun before, GenRun after)
    {
        using var ws = new HarnessWorkspace();
        using var vb = new SimVault(before.Vault);
        using var va = new SimVault(after.Vault);
        var mb = ws.Write(before);
        var ob = HarnessRunner.Scan(TodayPipeline.Instance, ws, mb, vb, new HarnessRunner.ScanOptions(Real: false, Explain: false));
        var ma = ws.Write(after);
        var oa = HarnessRunner.Scan(TodayPipeline.Instance, ws, ma, va, new HarnessRunner.ScanOptions(Real: false, Explain: false));
        return Metamorphic.Compare(rewrite, before, mb, ob, after, ma, oa);
    }

    /// <summary>Reordering: whether "was 11 before" is listed elsewhere depends on the files' order (seed 5828384).</summary>
    [Fact]
    public void ReorderingFiles_ChangesAnElsewhereListing_AsTheQuirkSays()
    {
        var f0 = F("f0.yaml", D(E("zqsentinel_password", "Zq9aaaaa-companion"), M("data", E("host", "MTE=", kind: "k8s-data")), E("type", "Opaque"), E("kind", "Secret"), E("apiVersion", "v1")));
        var f1 = F("f1.json", D(E("annotations", "was 11 before", GenStyle.JsonString)));
        var f2 = F("f2.yml", D(E("secretkeys", "11", GenStyle.Literal), E("totp", "11")));

        var differences = Compare(Metamorphic.Reorder, new GenRun { Seed = 1, Files = [f2, f1, f0] }, new GenRun { Seed = 1, Files = [f0, f2, f1] });

        output.WriteLine(string.Join("\n", differences));
        var d = Assert.Single(differences);
        Assert.Equal("was 11 before", d.Pair.Text);
        Assert.StartsWith("quirk: an elsewhere listing of a short value stored twice", d.Explained);
    }

    /// <summary>Quoting ON elsewhere in the run changes whether a setting under secret-version prints its rule (seed 69109113).</summary>
    [Fact]
    public void QuotingAnotherValue_ChangesASettingsRule_AsTheQuirkSays()
    {
        GenRun Run(GenStyle on)
        {
            _id = 0;
            return new GenRun
            {
                Seed = 2,
                Files = [F("f0.yaml", D(E("zqsentinel_password", "Zq9bbbbb-companion"), E("secret-version", "bearer", GenStyle.Single))), F("f2.yaml", D(E("pin-code", "ON", on)))],
            };
        }

        var differences = Compare(Metamorphic.Quoting, Run(GenStyle.Double), Run(GenStyle.Plain));

        output.WriteLine(string.Join("\n", differences));
        Assert.Equal(2, differences.Count);
        Assert.Contains(differences, d => d.Pair.Text == "ON" && d.Explained!.StartsWith("the plain-only null and boolean value exclusion", StringComparison.Ordinal));
        Assert.Contains(differences, d => d.Pair.Text == "bearer" && d.Explained!.StartsWith("quirk: a short redaction member inside a setting's key path", StringComparison.Ordinal));
    }

    /// <summary>Property 2: a value stored only as a suspicious key; its copy elsewhere has no item (seed 4276260).</summary>
    [Fact]
    public void AValueStoredOnlyAsASuspiciousKey_HasItsCopyUnlisted_AsTheQuirkSays()
    {
        var run = new GenRun
        {
            Seed = 3,
            Files = [F("f0.json", D(E("hook", "was Zq9FtQdVvvZKsBz1hemE6DnxbE before", GenStyle.JsonString), E("Zq9FtQdVvvZKsBz1hemE6DnxbE", "Zq9FtQdVvvZKsBz1hemE6DnxbE", GenStyle.JsonString)))],
        };
        using var ws = new HarnessWorkspace();
        using var vault = new SimVault([]);
        var r = PropertyRun.Make(ws, run, vault);

        var violations = PropertyTests.Violations(ws, r, null);

        output.WriteLine(string.Join("\n", violations));
        var v = Assert.Single(violations, v => v.Property == 2);
        Assert.Equal("silent-copy", v.Code);
        Assert.Equal(KnownTags.Quirk, PropertyTests.Known(v, r)?.Tag);
        Assert.StartsWith("a value stored only as a suspicious key", PropertyTests.Known(v, r)!.Name);
    }
}
