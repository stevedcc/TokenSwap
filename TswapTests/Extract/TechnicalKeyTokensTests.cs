using System.Text.Json;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5f (#557), item B: ordinary camel-case keys are not random-looking. For mapping keys only, entropy's digit test
/// reads the key with every allow-listed technical token (<c>k8s</c>, <c>ipv4</c>, <c>http2</c>, …) removed; a key with no
/// digit left is no entropy hit. Every row goes through the command, and the key appears in no output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class TechnicalKeyTokensTests
{
    /// <summary>The key's items (a suspicious key is printed as <c>[key]</c>, so the file holds this key alone).</summary>
    private static List<string> KeyItems(string key)
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", $"{key}: x\n");
        var text = f.Run("--dry-run", "a.yaml");
        var json = f.Run("--dry-run", "--json", "a.yaml");
        ExtractVaultTests.NoValue(text, key, key);
        ExtractVaultTests.NoValue(json, key + " (json)", key);
        return ScanFixture.Items(JsonDocument.Parse(json.Out).RootElement).Select(i => i.GetProperty("action").GetString()!).ToList();
    }

    [Theory]
    [InlineData("ipv4NativeRoutingCIDR")]
    [InlineData("k8sContainerMemoryWorkingSetBytes")]
    [InlineData("http2MonitoringEnabled")]
    [InlineData("servicePortHttp2Name")]
    [InlineData("clusterPoolIPv4PodCIDRList")]
    [InlineData("k8sServiceLookupConfigMapName")]
    public void AKeyWhoseDigitsAreAllInTechnicalTokens_GivesNoItem(string key) => Assert.Empty(KeyItems(key));

    [Theory]
    [InlineData("aB3xQ9zLm2Pq7RtW5kYv")]
    [InlineData("aB3dE6gH9jK2mN5pQ8rS")]
    [InlineData("3f9a1c7e5b2d8f4a6c0e9b1d7f3a5c8e2b4d6f0a")]
    [InlineData("k8sXq7Lm2Pz9Rt4Wv8Yn")]
    public void ARandomKey_IsStillSuspicious(string key) => Assert.Equal(["suspicious"], KeyItems(key));
}
