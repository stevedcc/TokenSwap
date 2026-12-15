using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5f (#557), item H: secret words run together in one key word are K words. A word that equals or ends with a
/// built-in pair run together (<c>secretkey</c>, <c>minioaccesskey</c>) is read as that pair; otherwise one that ends with
/// a long built-in word (<c>dbpassword</c>, <c>accesstoken</c>) is read as that word; one trailing <c>s</c> is stripped
/// first. Short words (<c>pass</c>, <c>auth</c>, <c>pin</c>) match only whole, so <c>bypass</c> and <c>oauth</c> don't
/// count. Every row goes through the command, and no value appears in any output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class RunTogetherWordsTests
{
    private const string Passphrase = "orbit-maple-quartz-river";
    private const string Human = "Winter2025!";
    private const string Random = "Zq8vR2mW7kT4pX9nB3sL6yH1";

    /// <summary>Bitnami Harbor's storage settings, the seeded chart test's four misses (two of them here, s3).</summary>
    [Fact]
    public void TheHarborShape_IsConverted()
    {
        var yaml = $"persistence:\n  imageChartStorage:\n    s3:\n      accesskey: \"{Passphrase}\"\n      secretkey: \"{Human}\"\n";
        using var f = new ScanFixture();
        f.Write("a.yaml", yaml);
        Assert.Equal("converted", ChartNoiseRows.Outcome(f, "persistence.imageChartStorage.s3.accesskey", Passphrase, Human));
        Assert.Equal("converted", ChartNoiseRows.Outcome(f, "persistence.imageChartStorage.s3.secretkey", Passphrase, Human));
    }

    [Fact]
    public void ARandomValue_UnderOssSecretkey_IsConverted() =>
        Assert.Equal("converted", ChartNoiseRows.Outcome($"oss:\n  secretkey: {Random}\n", "oss.secretkey", Random));

    [Theory]
    [InlineData("dbpassword", "hunter2")]
    [InlineData("ROOTPASSWORD", "hunter22")]
    [InlineData("accesstoken", Passphrase)]
    [InlineData("mysecret", Human)]
    [InlineData("mysecrets", "hunter22")]
    [InlineData("secretkeys", "hunter2")]
    [InlineData("s3secretkey", "hunter22")]
    [InlineData("minioaccesskey", "hunter22")]
    [InlineData("secretaccesskey", "hunter22")]
    [InlineData("dbpasswords", "hunter22")]
    [InlineData("accesskeys", "hunter22")]
    [InlineData("mycredentials", "hunter22")]
    public void ARunTogetherKeyWord_IsConverted(string key, string value) =>
        Assert.Equal("converted", ChartNoiseRows.Outcome($"{key}: \"{value}\"\n", key, value));

    /// <summary>Accepted parity: a one-word key behaves as its camel-case twin does.</summary>
    [Theory]
    [InlineData("nexttoken")]
    [InlineData("nextToken")]
    public void NextToken_IsConverted_AsItsCamelCaseTwin(string key) =>
        Assert.Equal("converted", ChartNoiseRows.Outcome($"{key}: abc123\n", key, "abc123"));

    [Fact]
    public void AnAkiaValue_UnderAccesskeyid_IsConvertedAsToday()
    {
        var akia = "AKIA" + new string('C', 16);
        Assert.Equal("converted", ChartNoiseRows.Outcome($"accesskeyid: {akia}\n", "accesskeyid", akia));
    }

    /// <summary>Short built-in words match whole only, and a word that only holds a long word in the middle doesn't count.</summary>
    [Theory]
    [InlineData("monkey", "banana")]
    [InlineData("bypass", "admin1")]
    [InlineData("compass", "north")]
    [InlineData("oauth", "enabled")]
    [InlineData("spin", "fast12")]
    [InlineData("mysqlpwd", "hunter22")]
    [InlineData("dbpass", "hunter22")]
    [InlineData("passwordhint", "hunter22")]
    public void NotAKeyWord_GivesNoItem(string key, string value) =>
        Assert.Equal("none", ChartNoiseRows.Outcome($"{key}: {value}\n", key, value));

    /// <summary>A counted word is read as the words it stands for, for every rule that reads the words.</summary>
    [Theory]
    [InlineData("s3secretkey", "s 3 secret key")]
    [InlineData("secretaccesskey", "secret access key")]
    [InlineData("dbpassword", "db password")]
    [InlineData("dbpasswords", "db passwords")]
    [InlineData("secretkeys", "secret keys")]
    [InlineData("mycredentials", "my credentials")]
    [InlineData("existingsecret", "existing secret")]
    [InlineData("password", "password")]
    [InlineData("apikey", "apikey")]
    [InlineData("passwords", "passwords")]
    [InlineData("bypass", "bypass")]
    [InlineData("monkey", "monkey")]
    public void ACountedWord_IsReadAsItsWords(string key, string words) =>
        Assert.Equal(words, string.Join(' ', KeyWords.Words(key)));

    /// <summary>B5b's references read the split words: <c>existingsecret</c> is silent as <c>existingSecret</c> is.</summary>
    [Fact]
    public void ARunTogetherExistingSecret_IsSilent_AsItsCamelCaseTwin() =>
        Assert.Equal("none", ChartNoiseRows.Outcome("existingsecret: my-app-tls\n", "existingsecret", "my-app-tls"));
}
