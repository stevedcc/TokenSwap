using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5b (#557, #171), item 5: placeholders, configuration words and counts are K-only silencers (not value
/// exclusions), so V, entropy, the Kubernetes data rule and C still fire on such a value.
/// </summary>
public sealed class PlaceholderTests
{
    private static Judgement J(string yaml, string? path = null) => DetectionTests.JudgeYaml(yaml, path);

    private static string Y(string yaml, string? path = null) => DetectionTests.Describe(J(yaml, path));

    public static TheoryData<string> SilentValues()
    {
        var data = new TheoryData<string>();
        foreach (var key in new[] { "password", "apiToken", "cookieSecret" })
            foreach (var value in new[]
                     {
                         "XXXXXXXXXXXXXXXX", "'********'", "<REQUIRED>", "YourPingdomApiToken", "your-api-key", "YOUR_API_KEY", "changeme",
                         "CHANGE_ME", "none", "required", "plain",
                     })
                data.Add($"{key}: {value}\n");
        return data;
    }

    [Theory]
    [MemberData(nameof(SilentValues))]
    [InlineData("auth: none\n")]
    [InlineData("auth_method: plain\n")]
    [InlineData("sslClientAuth: required\n")]
    [InlineData("numTokens: 256\n")]
    [InlineData("maxTokens: 4096\n")]
    [InlineData("password: xxxx\n")]
    [InlineData("password: '----'\n")]
    [InlineData("password: '<your token>'\n")]
    [InlineData("password: your token here\n")]
    [InlineData("password: yourApiKey\n")]
    [InlineData("password: TO-DO\n")]
    [InlineData("password: scram-sha-256\n")]
    [InlineData("password: DEFAULT\n")]
    [InlineData("token_bits: 2048\n")]
    [InlineData("{\"password_iterations\": 600000}")]
    // Owner decision 2026-12-15 (GLM M1 on B5e): a value made only of * . # ? - and _ is a placeholder, any mix, any length.
    [InlineData("password: \"-\"\n")]
    [InlineData("password: \"--\"\n")]
    [InlineData("password: \"***\"\n")]
    [InlineData("api_key: \"...\"\n")]
    [InlineData("password: \"?\"\n")]
    [InlineData("password: _\n")]
    [InlineData("password: \"#\"\n")]
    [InlineData("password: -.-\n")]
    [InlineData("{\"password\": \"-\"}")]
    public void Silent(string yaml)
    {
        var j = yaml.StartsWith('{') ? DetectionTests.JudgeJson(yaml) : J(yaml);
        Assert.True(j.Action is ItemAction.None, $"{yaml}: {j}");
    }

    [Theory]
    [InlineData("password: \"0000\"\n")]
    [InlineData("password: secret_pw\n")]
    [InlineData("password: yourock\n")]
    [InlineData("password: yourock12\n")]
    [InlineData("password: YOURPASSWORD\n")]
    [InlineData("password: YOURPASSWORD123\n")]
    [InlineData("password: X1X1X1X1\n")]
    [InlineData("password: XXxx\n")]
    [InlineData("password: xxx\n")]
    [InlineData("password: changeme2024\n")]
    [InlineData("apiKey: your_aB3dE6gH9jK2mN5pQ8rS\n")]
    [InlineData("password: \"<aB3dE6gH9jK2mN5pQ8rS>\"\n")]
    [InlineData("pin: 1234\n")]
    [InlineData("otp: 123456\n")]
    [InlineData("password: 12345678\n")]
    [InlineData("password: \"4096\"\n")]
    // Owner decision 2026-12-15: a value with any character outside * . # ? - _ is no placeholder by that rule.
    [InlineData("password: \"!@#$%^&*\"\n")]
    [InlineData("password: x\n")]
    [InlineData("password: XXX\n")]
    [InlineData("password: '\"'\n")]
    [InlineData("password: a-\n")]
    [InlineData("password: \"-1\"\n")]
    [InlineData("password: \"- -\"\n")]
    public void Converted(string yaml) => Assert.True(Y(yaml) == "converted", $"{yaml}: {Y(yaml)}");

    [Fact]
    public void APlainLeadingZero_IsStillAmbiguous() => Assert.True(Y("password: 0000\n") == "left:ambiguous-number", Y("password: 0000\n"));

    [Fact]
    public void AKubernetesSecret_StoresAPlaceholder()
    {
        var j = J("kind: Secret\nstringData:\n  password: \"<REQUIRED>\"\n", "stringData.password");
        Assert.True(j.Action is ItemAction.Converted && j.Hits.HasFlag(RuleHits.Kubernetes), j.ToString());
    }

    [Fact]
    public void Entropy_KeepsItsOutcome()
    {
        var j = J("apiKey: Zq8vR2mW7kT4pX9nB3sL6yH1\n");
        Assert.True(j.Action is ItemAction.Converted && j.Hits.HasFlag(RuleHits.Entropy), j.ToString());
    }

    [Fact]
    public void AVHit_KeepsItsOutcome_UnderAPlaceholderShape() =>
        Assert.True(Y("password: your-" + DetectionTests.Ghp + "\n") == "converted", "not converted");
}
