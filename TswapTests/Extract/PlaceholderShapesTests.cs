using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5f (#557), item F: more placeholder shapes, K-only silencers as B5b's are. The inner text is upper-case letters
/// and <c>_</c>, at least two letters, no digits, wrapped in one or more <c>_</c> on both sides (<c>_PASSWORD_</c>,
/// Temporal's chart), or in <c>%</c> or <c>@</c>. Every row goes through the command, and no value appears in any output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class PlaceholderShapesTests
{
    [Theory]
    [InlineData("_PASSWORD_")]
    [InlineData("__DB_PASS__")]
    [InlineData("_AB_")]
    [InlineData("\"%PASSWORD%\"")]
    [InlineData("\"@PASSWORD@\"")]
    [InlineData("'%DB_PASS%'")]
    public void APlaceholderShape_GivesNoItem(string value) =>
        Assert.Equal("none", ChartNoiseRows.Outcome($"apiToken: {value}\n", "apiToken", value.Trim('"', '\'')));

    [Theory]
    [InlineData("_password")]
    [InlineData("_K9X2Q7L4_")]
    [InlineData("P_ASS_WORD")]
    [InlineData("_A_")]
    [InlineData("_Password_")]
    [InlineData("\"%PASSWORD\"")]
    [InlineData("\"@PASSWORD%\"")]
    [InlineData("\"%K9X2Q7%\"")]
    public void NotAPlaceholder_IsStillConverted(string value) =>
        Assert.Equal("converted", ChartNoiseRows.Outcome($"apiToken: {value}\n", "apiToken", value.Trim('"')));

    /// <summary>A K-only silencer: a Kubernetes Secret's value of that shape is still stored.</summary>
    [Fact]
    public void AKubernetesSecret_StillStoresIt() =>
        Assert.Equal("converted", ChartNoiseRows.Outcome("kind: Secret\nstringData:\n  password: _PASSWORD_\n", "stringData.password", "_PASSWORD_"));
}
