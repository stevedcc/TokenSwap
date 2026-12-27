using Xunit;

namespace TswapTests.Extract;

/// <summary>A Kubernetes Secret type beside a secret, through the command (the rule itself: the library's ReferenceTests, in its repository).</summary>
[Collection(StaticSeamCollection.Name)]
public class ReferenceCommandTests
{
    private const string Mark = "B5B-MARK-21-tls-key";

    [Fact]
    public void AKubernetesSecretType_BesideASecret_IsSuggestedNotStored()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", $"tls:\n  password: {Mark}\n  secretType: kubernetes.io/tls\n");
        var json = f.Run("--dry-run", "--json", "a.yaml");
        var text = f.Run("--dry-run", "a.yaml");
        foreach (var run in new[] { json, text })
            ExtractVaultTests.NoValue(run, "kubernetes-type", Mark);

        var report = System.Text.Json.JsonDocument.Parse(json.Out).RootElement;
        var items = ScanFixture.Items(report);
        Assert.True(items.Count == 1 && items[0].GetProperty("line").GetInt32() == 2, "not one item, at the password");
        var setting = Assert.Single(report.GetProperty("possiblySettings").EnumerateArray());
        Assert.True(setting.GetProperty("shape").GetString() == "kubernetes-type", "shape");
        Assert.True(setting.GetProperty("keyPath").GetString() == "tls.secretType", "key path");
        Assert.True(text.Out.Contains("  a.yaml line 3: tls.secretType@1 (kubernetes-type)\n", StringComparison.Ordinal), "no setting line");
    }
}
