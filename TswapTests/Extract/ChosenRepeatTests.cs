using System.Text.Json;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5g (#557), item 1 (the orchestrator's ruling on the final review, 2026-12-15): a value stored because of a
/// <c>--convert</c> choice (a suggestion or not; by <c>all</c>, an ID or a location) is secret-like for listing its
/// repeats: a plain repeat and a comment holding it are <c>elsewhere</c> items, left in place, never converted by the
/// choice alone. Each row runs in text and --json and checks that no value reaches any output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ChosenRepeatTests
{
    private const string Sentinel = "zqsentinel_password: zq-sentinel-value-77\n";
    private const string SentinelValue = "zq-sentinel-value-77";
    private const string Short = "4817";
    private const string Url = "https://auth.zqchosen.example/oauth/token";

    private sealed record Row(int Line, string? KeyPath, string Action, string? Reason);

    /// <summary>The rows by <c>all</c> and ID (every platform), or by a full location (POSIX paths: Unix only).</summary>
    public static TheoryData<string, string> Rows(bool location)
    {
        var rows = new TheoryData<string, string>();
        foreach (var form in location ? ["location"] : new[] { "all", "id" })
        {
            rows.Add(form, "short");
            rows.Add(form, "url");
        }
        return rows;
    }

    [Theory]
    [MemberData(nameof(Rows), false)]
    public void AChosenSuggestion_ItsRepeats_AreListed_NeverConverted(string form, string kind) => ChosenSuggestion(form, kind);

    [UnixTheory("full locations are POSIX paths")]
    [MemberData(nameof(Rows), true)]
    public void AChosenSuggestion_ByLocation_ItsRepeats_AreListed_NeverConverted(string form, string kind) => ChosenSuggestion(form, kind);

    private static void ChosenSuggestion(string form, string kind)
    {
        using var f = new ScanFixture();
        var (key, value) = kind == "short" ? ("tokenPort", Short) : ("token_url", Url);
        f.Write("a.yaml", $"{key}: {value}\nother: {value}\n# was {value}\n" + Sentinel);
        string[] values = [value, SentinelValue];

        // Without --convert the value is a suggestion and its repeats are no items (B5f item A).
        var before = JsonDocument.Parse(f.Run("--dry-run", "--json", "a.yaml").Out).RootElement.Clone();
        var suggestion = before.GetProperty("possiblySettings").EnumerateArray().Single(s => s.GetProperty("keyPath").GetString() == key);
        string choice = form switch
        {
            "all" => "all",
            "id" => suggestion.GetProperty("id").GetString()!,
            _ => f.Root + "/a.yaml#" + key + "@1",
        };

        var text = f.Run("--dry-run", "--convert", choice, "a.yaml");
        var json = f.Run("--dry-run", "--json", "--convert", choice, "a.yaml");
        var row = form + " " + kind;
        ExtractVaultTests.NoValue(text, row + " (text)", values);
        ExtractVaultTests.NoValue(json, row + " (json)", values);
        var report = JsonDocument.Parse(json.Out).RootElement.Clone();
        static string? S(JsonElement e, string name) => e.TryGetProperty(name, out var p) && p.ValueKind is JsonValueKind.String ? p.GetString() : null;
        var items = ScanFixture.Items(report).Where(i => S(i, "keyPath") != "zqsentinel_password")
            .Select(i => new Row(i.GetProperty("line").GetInt32(), S(i, "keyPath"), S(i, "action")!, S(i, "reason"))).ToList();

        Assert.True(items.SequenceEqual([
                new Row(1, key, "converted", null),
                new Row(2, "other", "left-in-place", "elsewhere"),
                new Row(3, "(comment)", "left-in-place", "elsewhere"),
            ]), row + ": " + string.Join(", ", items));
        Assert.Equal(3, json.Exit);
        Assert.Equal(3, text.Exit);
        Assert.Contains("  ⚠ a-" + key.ToLowerInvariant() + ": repeated 2 times elsewhere (lines 2, 3)", text.Out, StringComparison.Ordinal);
    }

    /// <summary>
    /// A repeat that is a suggestion of its own (tokenTimeout beside a chosen tokenPort) is listed: an elsewhere item replaces
    /// a setting on the same token (B5b), as for a repeat that is a setting on its own (item 1); it is not converted.
    /// </summary>
    [Fact]
    public void ARepeatThatIsASuggestion_ById_IsListed() => RepeatThatIsASuggestion("id");

    [UnixFact("full locations are POSIX paths")]
    public void ARepeatThatIsASuggestion_ByLocation_IsListed() => RepeatThatIsASuggestion("location");

    private static void RepeatThatIsASuggestion(string form)
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", $"tokenPort: {Short}\ntokenTimeout: {Short}\n" + Sentinel);
        var before = JsonDocument.Parse(f.Run("--dry-run", "--json", "a.yaml").Out).RootElement.Clone();
        var choice = form == "id" ? ConvertTests.Ids(before)["tokenPort"] : f.Root + "/a.yaml#tokenPort@1";
        var json = f.Run("--dry-run", "--json", "--convert", choice, "a.yaml");
        ExtractVaultTests.NoValue(json, form, Short, SentinelValue);
        ExtractVaultTests.NoValue(f.Run("--dry-run", "--convert", choice, "a.yaml"), form + " (text)", Short, SentinelValue);
        var report = JsonDocument.Parse(json.Out).RootElement;
        var items = ScanFixture.Items(report).Where(i => i.GetProperty("keyPath").GetString() != "zqsentinel_password")
            .Select(i => $"{i.GetProperty("line").GetInt32()} {i.GetProperty("action").GetString()} {(i.TryGetProperty("reason", out var r) ? r.GetString() : null)}").ToList();
        Assert.Equal(["1 converted ", "2 left-in-place elsewhere"], items);
        Assert.Empty(report.GetProperty("possiblySettings").EnumerateArray());
        Assert.Equal(3, json.Exit);
    }
}
