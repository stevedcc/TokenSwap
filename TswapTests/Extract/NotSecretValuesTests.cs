using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5f (#557), item D: values under K words that are not secrets. D.1 durations and D.3 quoted booleans are K-only
/// silencers after B5b's setting rule; D.2 adds quantity words to B5b's counts; D.4 makes <c>role</c> and <c>roles</c>
/// built-in last words (the built-in row). The HMAC family joins B5b's setting identifiers. Every row goes through the
/// command, and no value appears in any output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class NotSecretValuesTests
{
    /// <summary>A secret beside every row: NoValue checks it, and the row's value when it is long enough not to be a word of
    /// the report itself (<c>on</c>, <c>true</c> and <c>5</c> are).</summary>
    private const string Mark = "B5F-D-MARK-77-zq";

    private static string Outcome(string key, string value, string? yamlValue = null) =>
        ChartNoiseRows.Outcome($"client_secret: {Mark}\n{key}: {yamlValue ?? value}\n", key, value.Length >= 6 ? [Mark, value] : [Mark]);

    // ---------------------------------------------------------------- D.1, durations

    [Theory]
    [InlineData("access_token", "1 hour", "'1 hour'")]
    [InlineData("id_token", "1 hour", "'1 hour'")]
    [InlineData("refresh_token", "1 hour and 30 minutes", "'1 hour and 30 minutes'")]
    [InlineData("refresh_token", "2 days, 3 hours", "\"2 days, 3 hours\"")]
    [InlineData("refresh_token", "1 week 2 days", null)]
    [InlineData("token", "1.5 years", null)]
    [InlineData("password", "30s", null)]
    [InlineData("token", "5m", null)]
    [InlineData("token", "1h30m", null)]
    [InlineData("token", "24h", null)]
    [InlineData("token", "7d", null)]
    [InlineData("token", "500ms", null)]
    public void D1_ADuration_GivesNoItem(string key, string value, string? yamlValue) => Assert.Equal("none", Outcome(key, value, yamlValue));

    [Theory]
    [InlineData("token", "3600abcdefXYZ987", "\"3600abcdefXYZ987\"")]
    [InlineData("password", "1 hourglass", "'1 hourglass'")]
    [InlineData("password", "30x", null)]
    [InlineData("password", "1h30", null)]
    [InlineData("password", "hours", null)]
    [InlineData("password", "1 hour and", "'1 hour and'")]
    public void D1_NotADuration_IsStillConverted(string key, string value, string? yamlValue) =>
        Assert.Equal("converted", Outcome(key, value, yamlValue));

    /// <summary>B5b's setting rule runs first: a duration under a setting key stays a suggestion.</summary>
    [Fact]
    public void D1_UnderASettingKey_StaysASuggestion() => Assert.Equal("setting", Outcome("tokenExpiry", "1h"));

    [Fact]
    public void D1_AJwt_IsStillConverted() =>
        Assert.Equal("converted", Outcome("access_token", DetectionTests.Jwt, "'" + DetectionTests.Jwt + "'"));

    [Fact]
    public void D1_AKubernetesSecret_StillStoresADuration() =>
        Assert.Equal("converted", ChartNoiseRows.Outcome("kind: Secret\nstringData:\n  password: 30s\n  token: " + Mark + "\n", "stringData.password", Mark));

    // ---------------------------------------------------------------- D.2, counts

    [Theory]
    [InlineData("tokenExpiration", "3600")]
    [InlineData("tokenDuration", "3600")]
    [InlineData("tokenPeriod", "60")]
    [InlineData("tokenDelay", "5")]
    [InlineData("tokenSeconds", "86400")]
    public void D2_ACount_GivesNoItem(string key, string value) => Assert.Equal("none", Outcome(key, value));

    [Fact]
    public void D2_AQuotedNumber_IsNoCount() => Assert.Equal("converted", Outcome("tokenExpiration", "3600", "\"3600\""));

    // ---------------------------------------------------------------- D.3, quoted booleans

    [Theory]
    [InlineData("applyAbsoluteExpirationOnRefreshToken", "true", "\"true\"")]
    [InlineData("password", "yes", "\"yes\"")]
    [InlineData("password", "FALSE", "'FALSE'")]
    [InlineData("password", "No", "\"No\"")]
    [InlineData("password", "on", "\"on\"")]
    [InlineData("password", "Off", "'Off'")]
    public void D3_AQuotedBoolean_GivesNoItem(string key, string value, string yamlValue) => Assert.Equal("none", Outcome(key, value, yamlValue));

    [Fact]
    public void D3_AQuotedBoolean_InJson_GivesNoItem()
    {
        using var f = new ScanFixture();
        f.Write("a.json", "{\"client_secret\": \"" + Mark + "\", \"password\": \"true\"}");
        var json = f.Run("--dry-run", "--json", "a.json");
        ExtractVaultTests.NoValue(json, "json boolean", Mark);
        ExtractVaultTests.NoValue(f.Run("--dry-run", "a.json"), "json boolean (text)", Mark);
        Assert.DoesNotContain(ScanFixture.Items(System.Text.Json.JsonDocument.Parse(json.Out).RootElement),
            i => i.GetProperty("keyPath").GetString() == "password");
    }

    [Theory]
    [InlineData("password", "true1", "\"true1\"")]
    [InlineData("password", "yes!", "\"yes!\"")]
    public void D3_NotABoolean_IsStillConverted(string key, string value, string yamlValue) =>
        Assert.Equal("converted", Outcome(key, value, yamlValue));

    [Fact]
    public void D3_AKubernetesSecret_StillStoresAQuotedBoolean() =>
        Assert.Equal("converted", ChartNoiseRows.Outcome("kind: Secret\nstringData:\n  password: \"true\"\n  token: " + Mark + "\n", "stringData.password", Mark));

    // ---------------------------------------------------------------- D.4, roles

    [Theory]
    [InlineData("GF_AUTH_ANONYMOUS_ORG_ROLE", "Admin")]
    [InlineData("authRoles", "admin")]
    public void D4_UnderARoleKey_GivesNoItem(string key, string value) => Assert.Equal("none", Outcome(key, value));

    [Fact]
    public void D4_AVHit_IsLeftInPlace_ExcludedShape() =>
        Assert.Equal("left-in-place:excluded-shape", Outcome("authRole", DetectionTests.Ghp));

    // ---------------------------------------------------------------- the HMAC identifiers

    [Theory]
    [InlineData("tsigSecretAlg", "hmac-sha256")]
    [InlineData("tsigSecretAlg", "hmac-md5")]
    [InlineData("tsigSecretAlg", "HMAC-SHA512")]
    public void AnHmacAlgorithm_IsASuggestion(string key, string value) => Assert.Equal("setting", Outcome(key, value));
}
