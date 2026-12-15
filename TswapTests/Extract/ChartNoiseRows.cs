using System.Text.Json;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5f (#557): one row through the command. A file is scanned by a dry run, as text and as <c>--json</c>; neither run
/// may hold a value (<see cref="ExtractVaultTests.NoValue"/>), and the outcome at a key path is read from the JSON report.
/// </summary>
internal static class ChartNoiseRows
{
    /// <summary>
    /// The outcome at <paramref name="keyPath"/> (the item's <c>keyPath</c> without its <c>@document</c> suffix):
    /// <c>none</c>, <c>converted</c>, <c>suspicious</c>, <c>left-in-place:&lt;reason&gt;</c>, or <c>setting</c> (a
    /// <c>possiblySettings</c> entry and no item). <paramref name="values"/> must appear in no output.
    /// </summary>
    public static string Outcome(string yaml, string keyPath, params string[] values)
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", yaml);
        return Outcome(f, keyPath, values);
    }

    /// <summary><see cref="Outcome(string, string, string[])"/> on a fixture whose file <c>a.yaml</c> is written.</summary>
    public static string Outcome(ScanFixture f, string keyPath, params string[] values)
    {
        var text = f.Run("--dry-run", "a.yaml");
        var json = f.Run("--dry-run", "--json", "a.yaml");
        ExtractVaultTests.NoValue(text, keyPath, values);
        ExtractVaultTests.NoValue(json, keyPath + " (json)", values);
        var report = JsonDocument.Parse(json.Out).RootElement;
        var items = ScanFixture.Items(report).Where(i => Bare(i.GetProperty("keyPath").GetString()) == keyPath).ToList();
        Assert.True(items.Count <= 1, $"{keyPath}: {items.Count} items");
        // A key path printed as [key] (it spells a value) would hide the item: such a row needs another key.
        Assert.True(items.Count == 1 || !json.Out.Contains("[key]", StringComparison.Ordinal), $"{keyPath}: a key path is printed as [key]");
        if (items.Count == 1)
        {
            var item = items[0];
            var action = item.GetProperty("action").GetString()!;
            return item.TryGetProperty("reason", out var reason) && reason.ValueKind is JsonValueKind.String
                ? action + ":" + reason.GetString()
                : action;
        }
        var settings = report.TryGetProperty("possiblySettings", out var s) ? s.EnumerateArray().ToList() : [];
        return settings.Any(e => Bare(e.GetProperty("keyPath").GetString()) == keyPath) ? "setting" : "none";
    }

    private static string? Bare(string? keyPath) =>
        keyPath is null ? null : keyPath.LastIndexOf('@') is var at && at > 0 ? keyPath[..at] : keyPath;
}
