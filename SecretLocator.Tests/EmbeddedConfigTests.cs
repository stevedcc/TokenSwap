using Xunit;

namespace SecretLocator.Tests;

/// <summary>An embedded block's flag and its inner values, which a scan shows only together.</summary>
public class EmbeddedConfigTests
{
    [Theory]
    [InlineData("oidc: |\n  token_url: https://auth.example.com/token\n", new string[0])]
    [InlineData("oidc: |\n  token_url: https://auth.example.com/token\n  token_ttl: 300\n", new string[0])]
    [InlineData("oidc: |\n  token_ttl: 300\n  password: Xk29fLq81mZ\n", new[] { "Xk29fLq81mZ" })]
    public void ASettingIsNoInnerValue_AndNoReasonToFlag(string yaml, string[] inner)
    {
        var block = YamlScalarReader.Read(yaml).Scalars.Single(s => !s.IsKey);
        var (flag, values) = EmbeddedConfig.Judge(block, yaml, DetectionRules.BuiltIn);
        Assert.Equal(inner.Length > 0, flag);
        Assert.Equal(inner, values);
    }
}
