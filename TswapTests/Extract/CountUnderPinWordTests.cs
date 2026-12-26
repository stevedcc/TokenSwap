using System.Text.Json;
using SecretLocator;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B6c (#580), item 1 (row 15): a count is a count under a PIN word or a capability word too. Where the setting rule
/// can't apply to the path (<see cref="SettingValues.IsSetting"/> is off under either word), a typed number under a last
/// key with a quantity word is a count even when that last key's last word is a setting word, and
/// <c>override.silence.count</c> silences it.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class CountUnderPinWordTests
{
    private static ScalarDecision DecideYaml(string yaml, string path)
    {
        var r = DetectionTests.ReadYaml(yaml);
        var s = Assert.Single(r.Scalars, x => !x.IsKey && YamlScalarReaderTests.PathText(x.Path) == path);
        var context = new ScalarContext(InputFormat.Yaml, Detection.SecretDocuments(r).Contains(s.Document), yaml);
        var decision = Detection.Decide(s, context, ExtractRules.BuiltIn);
        Assert.Equal(Detection.Judge(s, context, ExtractRules.BuiltIn), decision.Judgement);
        return decision;
    }

    private static string Shape(Judgement j) =>
        $"{j.Action} hits={j.Hits} row={j.Row} cell={j.Cell} silencer={j.Silencer ?? "-"} stored={j.StoredOutcome?.Action.ToString() ?? "-"}";

    private const string SilencedCount = "None hits=None row=None cell=Silent silencer=count stored=-";

    [Theory]
    [InlineData("totp:\n  secret_size: 32\n", "totp.secret_size")]
    [InlineData("totp.secret_size: 32\n", "totp.secret_size")]
    [InlineData("webhook:\n  secret_size: 32\n", "webhook.secret_size")]
    [InlineData("pin_length: 6\n", "pin_length")]
    public void ANumberUnderAQuantityWord_WhereTheSettingRuleIsOff_IsSilencedAsACount(string yaml, string path)
    {
        var d = DecideYaml(yaml, path);
        Assert.Equal("override.silence.count", d.Override.Id);
        Assert.Equal(SilencedCount, Shape(d.Judgement));
    }

    [Theory]
    [InlineData("otp.code: 123456\n", "otp.code")]
    [InlineData("otp_code: 123456\n", "otp_code")]
    [InlineData("pin: 4821\n", "pin")]
    public void ANumberUnderAPinWord_WithNoQuantityWord_IsConvertedAsToday(string yaml, string path)
    {
        var d = DecideYaml(yaml, path);
        Assert.Equal("override.keep", d.Override.Id);
        Assert.Equal(ItemAction.Converted, d.Judgement.Action);
        Assert.Null(d.Judgement.Silencer);
    }

    [Fact]
    public void ASettingWordUnderNoPinWord_IsASuggestionAsToday()
    {
        var d = DecideYaml("cache:\n  secret_size: 32\n", "cache.secret_size");
        Assert.Equal("override.setting", d.Override.Id);
        Assert.Equal("Setting hits=None row=None cell=Silent silencer=- stored=Converted", Shape(d.Judgement));
    }

    [Fact]
    public void AQuotedNumberUnderAPinWord_IsNotATypedNumber_AndIsConvertedAsToday()
    {
        var d = DecideYaml("totp:\n  secret_size: \"32\"\n", "totp.secret_size");
        Assert.Equal("override.keep", d.Override.Id);
        Assert.Equal("Converted hits=K row=None cell=Converted silencer=- stored=-", Shape(d.Judgement));
    }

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
