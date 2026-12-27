using System.Text.Json;
using Xunit;

namespace TswapTests.Extract;

/// <summary>A count under a PIN word, through the command (the rule itself: the library's CountUnderPinWordTests, in its repository).</summary>
[Collection(StaticSeamCollection.Name)]
public class CountUnderPinWordCommandTests
{
    [Fact]
    public void ThroughTheCommand_WithV_TheCountIsListedAsSilenced()
    {
        using var f = new ScanFixture();
        f.Machine.Verbose = true;
        f.Write("a.yaml", "totp:\n  secret_size: 32\nzqsentinel_password: zq-sentinel-value-77\n");
        var text = f.Run("--dry-run", "a.yaml");
        var json = f.Run("--dry-run", "--json", "a.yaml");
        ExtractVaultTests.NoValue(text, "count under totp (text)", ["zq-sentinel-value-77"]);
        ExtractVaultTests.NoValue(json, "count under totp (json)", ["zq-sentinel-value-77"]);
        Assert.Contains(
            "  · line 2  totp.secret_size: silenced: key word \"secret\" (K); a K-only silencer: a count under a quantity word; rows: cell.none.k > override.silence.count\n",
            text.Out, StringComparison.Ordinal);
        var report = JsonDocument.Parse(json.Out).RootElement;
        Assert.DoesNotContain(ScanFixture.Items(report), i => i.GetProperty("keyPath").GetString() == "totp.secret_size");
        var why = report.GetProperty("silenced").EnumerateArray().Single(i => i.GetProperty("keyPath").GetString() == "totp.secret_size")
            .GetProperty("why");
        Assert.Equal("count", why.GetProperty("silencedBy").GetString());
        Assert.Equal("override.silence.count", why.GetProperty("decidedBy").GetString());
    }
}
