using System.Text.Json;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5f (#557), item A (the owner's decision, 2026-12-15): <c>elsewhere</c> repeats are listed only for a
/// secret-like value (a V, entropy, Kubernetes or C hit, or chosen with <c>--convert</c>, in any judgement that stores or
/// plans it; or a value the vault held before the run), and the text report collapses them to one line per value per
/// file. Every row asserts that no output holds a value.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ElsewhereSecretLikeTests
{
    private sealed record Row(int Line, string Action, string? Reason, int? Repeats);

    private static (List<Row> Items, (int Exit, string Out, string Err) Text, int JsonExit) Scan(ScanFixture f, string text, params string[] values)
    {
        f.Write("a.yaml", text);
        var run = f.Run("--dry-run", "a.yaml");
        var json = f.Run("--dry-run", "--json", "a.yaml");
        ExtractVaultTests.NoValue(run, "elsewhere (text)", values);
        ExtractVaultTests.NoValue(json, "elsewhere (json)", values);
        var items = ScanFixture.Items(JsonDocument.Parse(json.Out).RootElement)
            .Select(i => new Row(i.GetProperty("line").GetInt32(), i.GetProperty("action").GetString()!,
                i.TryGetProperty("reason", out var r) && r.ValueKind is JsonValueKind.String ? r.GetString() : null,
                i.TryGetProperty("repeats", out var n) && n.ValueKind is JsonValueKind.Number ? n.GetInt32() : null))
            .ToList();
        return (items, run, json.Exit);
    }

    /// <summary>Superset's chart: a weak value stored only by its key word, repeated in an image, a comment and keys.</summary>
    [Fact]
    public void AWeakValue_StoredByItsKeyWordOnly_ListsNoRepeat()
    {
        using var f = new ScanFixture();
        var (items, text, jsonExit) = Scan(f,
            "password: superset\nimage: apache/superset:latest\n# superset settings\nsupersetNode:\n  enabled: true\nnote: run superset now\n" +
            "# see superset docs\n", "superset");

        Assert.Equal([new Row(1, "converted", null, null)], items);
        Assert.True(text.Exit == 0 && jsonExit == 0, "the repeats changed the exit code");
        Assert.DoesNotContain("elsewhere", text.Out, StringComparison.Ordinal);
    }

    [Fact]
    public void ASecretLikeValue_RepeatedInTwoComments_IsOneCollapsedLine()
    {
        using var f = new ScanFixture();
        var ghp = DetectionTests.Ghp;
        var (items, text, jsonExit) = Scan(f, $"token: {ghp}\n# was {ghp}\nmode: fast\n# old {ghp}\n", ghp);

        Assert.Equal([new Row(1, "converted", null, null), new Row(2, "left-in-place", ItemReasons.Elsewhere, 2),
            new Row(4, "left-in-place", ItemReasons.Elsewhere, 2)], items);
        Assert.True(text.Exit == 3 && jsonExit == 3, "exit");
        Assert.Contains("  ⚠ a-token: repeated 2 times elsewhere (lines 2, 4): plaintext secret would be left in place (would be stored). " +
            "It is a stored value inside a comment, a key or a larger value, which a marker can't name, or a short or all-digit value equal to " +
            "one stored elsewhere, which tswap doesn't convert on that alone: check whether it is the secret. Move it out by hand, before anything " +
            "else reads this file.\n", text.Out, StringComparison.Ordinal);
        Assert.True(text.Out.Split('\n').Count(l => l.Contains("elsewhere", StringComparison.Ordinal)) == 1, "not one collapsed line");
    }

    [Fact]
    public void OneRepeat_IsSaidInTheSingular()
    {
        using var f = new ScanFixture();
        var ghp = DetectionTests.Ghp;
        var (_, text, _) = Scan(f, $"token: {ghp}\n# was {ghp}\n", ghp);
        Assert.Contains("  ⚠ a-token: repeated 1 time elsewhere (line 2): plaintext secret would be left in place", text.Out, StringComparison.Ordinal);
    }

    [Fact]
    public void AWeakVaultValue_RepeatedInAComment_IsListed()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("hunter22", "ingest", "stored");
        var (items, text, _) = Scan(f, "mode: fast\n# was hunter22\n", "hunter22");

        Assert.Equal([new Row(2, "left-in-place", ItemReasons.Elsewhere, 1)], items);
        Assert.Contains("  ⚠ stored: repeated 1 time elsewhere (line 2)", text.Out, StringComparison.Ordinal);
    }

    [Fact]
    public void AWeakKubernetesSecretValue_Repeated_IsListed()
    {
        using var f = new ScanFixture();
        var (items, _, _) = Scan(f, "kind: Secret\nstringData:\n  password: hunter22\n# was hunter22\n", "hunter22");

        Assert.Contains(new Row(3, "converted", null, null), items);
        Assert.Contains(new Row(4, "left-in-place", ItemReasons.Elsewhere, 1), items);
    }

    /// <summary>An entropy hit and a C hit make a value secret-like too.</summary>
    [Fact]
    public void AnEntropyAndACapabilityValue_Repeated_AreListed()
    {
        using var f = new ScanFixture();
        const string Random = "Zq8vR2mW7kT4pX9nB3sL6yH1";
        const string Url = "https://ntfy.sh/zqtopicabc";
        var (items, _, _) = Scan(f, $"apiKey: {Random}\nhook: {Url}\n# was {Random}\n# and {Url}\n", Random, Url);

        Assert.Contains(new Row(3, "left-in-place", ItemReasons.Elsewhere, 1), items);
        Assert.Contains(new Row(4, "left-in-place", ItemReasons.Elsewhere, 1), items);
    }

    /// <summary>A repeat that carries its own judgement keeps its own item: a suspicious comment stays suspicious.</summary>
    [Fact]
    public void ARepeatWithItsOwnJudgement_KeepsItsItem()
    {
        using var f = new ScanFixture();
        var ghp = DetectionTests.Ghp;
        var (items, text, _) = Scan(f, $"password: superset\n# superset {ghp}\n", "superset", ghp);

        Assert.Equal([new Row(1, "converted", null, null), new Row(2, "suspicious", null, null)], items);
        Assert.True(text.Exit == 2, "exit");
    }
}
