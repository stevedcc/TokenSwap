using System.Text.Json;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B6c (#580), row 6 (the orchestrator's ruling, 2026-12-23: decided, pinned): once the vault holds a short or
/// numeric value, a setting equal to it gets its F hit before the suggestion IDs are made (ExtractScan.RuleF), so it is a
/// held repeat (row 5) with no ID; <c>--convert</c> by full location stores it. Each row runs in text and --json and
/// checks that no value reaches any output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ChosenShortSuggestionTests
{
    private const string Sentinel = "zqsentinel_password: zq-sentinel-value-77\n";
    private const string SentinelValue = "zq-sentinel-value-77";
    private const string Key = "token_port";
    private const string Value = "30";

    /// <summary>The file, a suggestion while the vault doesn't hold its value, then the value ingested.</summary>
    private static ScanFixture WithTheVaultHoldingTheValue()
    {
        var f = new ScanFixture();
        f.Write("a.yaml", $"{Key}: {Value}\n" + Sentinel);
        var (before, _) = DryRun(f, "before the vault holds it");
        Assert.Equal(Key, S(Assert.Single(before.GetProperty("possiblySettings").EnumerateArray()), "keyPath"));
        f.Machine.Ok(Value, "ingest", "zq-held-port");
        return f;
    }

    private static (JsonElement Report, (int Exit, string Out, string Err) Text) DryRun(ScanFixture f, string row, params string[] args)
    {
        var text = f.Run(["--dry-run", .. args, "a.yaml"]);
        var json = f.Run(["--dry-run", "--json", .. args, "a.yaml"]);
        Assert.True(json.Out.Length > 0, $"{row}: exit {json.Exit}, stderr: {json.Err}");
        // The value (2 characters) can occur in any output; the sentinel stands in for it.
        ExtractVaultTests.NoValue(text, row + " (text)", SentinelValue);
        ExtractVaultTests.NoValue(json, row + " (json)", SentinelValue);
        return (JsonDocument.Parse(json.Out).RootElement.Clone(), text);
    }

    private static string? S(JsonElement e, string name) => e.TryGetProperty(name, out var p) && p.ValueKind is JsonValueKind.String ? p.GetString() : null;

    private static List<string> Items(JsonElement report) =>
        [.. ScanFixture.Items(report).Where(i => S(i, "keyPath") != "zqsentinel_password")
            .Select(i => $"{i.GetProperty("line").GetInt32()} {S(i, "keyPath")} {S(i, "action")} {S(i, "reason")}".TrimEnd())];

    [Fact]
    public void OnceTheVaultHoldsAShortValue_ASettingEqualToIt_IsAHeldRepeat_WithNoId()
    {
        using var f = WithTheVaultHoldingTheValue();
        var (report, _) = DryRun(f, "no --convert");
        Assert.Equal([$"1 {Key} left-in-place elsewhere"], Items(report));
        Assert.Empty(report.GetProperty("possiblySettings").EnumerateArray());
    }

    [UnixFact("full locations are POSIX paths")]
    public void OnceTheVaultHoldsAShortValue_ConvertByFullLocation_StoresTheSettingEqualToIt()
    {
        using var f = WithTheVaultHoldingTheValue();
        var (report, text) = DryRun(f, "location", "--convert", f.Root + "/a.yaml#" + Key + "@1");
        Assert.Equal([$"1 {Key} converted"], Items(report));
        Assert.Empty(report.GetProperty("possiblySettings").EnumerateArray());
        Assert.Contains("already in the vault", text.Out, StringComparison.Ordinal);
    }
}
