using SecretLocator;
using TswapCli;
using System.Text.Json;
using TswapCore.Extract;
using Xunit;
using static TswapTests.Extract.AttachRunTests;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5b (#557, #171), item 1: a setting-shaped value under a K-only key is suggested, not stored
/// (<see cref="ItemAction.Setting"/>), unless it holds a stored, planned or flagged value (the fixed-point demotion).
/// Every value is a marker; no assertion compares output text with <c>Assert.Equal</c>.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class SettingNotStoredTests : IDisposable
{
    public void Dispose() => SettingShapes.DemoteForTests = true;

    private const string M1 = "B5B-MARK-11-client";
    private const string M2 = "B5B-MARK-12-token";
    private const string IdpToken = "https://idp.example.com/oauth2/token";

    private sealed record Scan((int Exit, string Out, string Err) Json, (int Exit, string Out, string Err) Text, JsonElement Report)
    {
        public List<JsonElement> Items => ScanFixture.Items(Report);
        public List<JsonElement> Settings => [.. Report.GetProperty("possiblySettings").EnumerateArray()];
        public JsonElement At(int line) => Items.Single(i => i.GetProperty("line").GetInt32() == line);
        public string Action(int line) => At(line).GetProperty("action").GetString()!;
    }

    /// <summary>A dry run of <paramref name="yaml"/> (as <c>a.yaml</c>), --json and text, each checked for every marker.</summary>
    private static Scan DryRun(ScanFixture f, string yaml, string row, params string[] markers)
    {
        f.Write("a.yaml", yaml);
        var json = f.Run("--dry-run", "--json", "a.yaml");
        var text = f.Run("--dry-run", "a.yaml");
        foreach (var run in new[] { json, text })
            ExtractVaultTests.NoValue(run, row, markers);
        return new Scan(json, text, JsonDocument.Parse(json.Out).RootElement.Clone());
    }

    /// <summary>
    /// GLM final review I3: a row's own value (after <c>key: </c>), for the no-value check; a value under 8 characters
    /// (<c>6</c>, <c>300</c>, <c>bearer</c>) is left out, as such a text can occur in any output.
    /// </summary>
    private static string[] Checked(string row)
    {
        var value = row[(row.IndexOf(": ", StringComparison.Ordinal) + 2)..];
        return value.Length >= 8 ? [value] : [];
    }

    // ---------------------------------------------------------------- not stored, one suggestion each

    [Fact]
    public void ATokenUrlBesideASecret_IsSuggestedNotStored()
    {
        using var f = new ScanFixture();
        var s = DryRun(f, $"client_secret: {M1}\ntoken_url: {IdpToken}\n", "token_url", M1, IdpToken);

        var item = Assert.Single(s.Items);
        Assert.True(item.GetProperty("line").GetInt32() == 1 && s.Action(1) == "converted", "client_secret is not the one converted item");
        var setting = Assert.Single(s.Settings);
        Assert.True(setting.GetProperty("shape").GetString() == "url", "shape");
        Assert.True(setting.GetProperty("keyPath").GetString() == "token_url", "key path");
        Assert.True(setting.GetProperty("name").GetString() == item.GetProperty("name").GetString(), "the suggestion names another secret");
        Assert.True(s.Json.Exit == 0 && s.Text.Exit == 0, "exit");
        Assert.True(s.Report.GetProperty("summary").GetProperty("converted").GetInt32() == 1, "summary");
    }

    [Theory]
    [InlineData("token_ttl: 300", "number")]
    [InlineData("token_type: bearer", "identifier")]
    [InlineData("auth_host: idp.example.com", "host")]
    public void EachShape_IsSuggestedNotStored(string row, string shape)
    {
        using var f = new ScanFixture();
        var s = DryRun(f, $"token: {M2}\n{row}\n", row, [M2, .. Checked(row)]);

        Assert.True(Assert.Single(s.Items).GetProperty("line").GetInt32() == 1, row + ": the setting is an item");
        var setting = Assert.Single(s.Settings);
        Assert.True(setting.GetProperty("shape").GetString() == shape, row + ": shape");
        Assert.True(setting.GetProperty("name").GetString() == s.At(1).GetProperty("name").GetString(), row + ": target");
        Assert.True(s.Json.Exit == 0, row + ": exit");
    }

    [Fact]
    public void ATokenUriAlone_IsSuggestedWithNoTarget()
    {
        using var f = new ScanFixture();
        var s = DryRun(f, "token_uri: https://oauth2.googleapis.com/token\n", "token_uri alone", "https://oauth2.googleapis.com/token");

        Assert.Empty(s.Items);
        var setting = Assert.Single(s.Settings);
        Assert.True(setting.TryGetProperty("name", out var name) && name.ValueKind is JsonValueKind.Null, "name is not written as null");
        Assert.True(setting.GetProperty("ruleNote").GetString() == "(no secret beside it to attach to)", "rule note");
        Assert.True(setting.GetProperty("rule").ValueKind is JsonValueKind.Null, "a rule line");
        Assert.True(s.Text.Out.Contains("\n    (no secret beside it to attach to)\n", StringComparison.Ordinal), "no NoTargetLine in text");
        Assert.True(s.Text.Out.Contains("  a.yaml line 1: token_uri@1 (url)\n", StringComparison.Ordinal), "no SettingLine in text");
        Assert.True(s.Json.Exit == 0 && s.Text.Exit == 0, "exit");
    }

    [Fact]
    public void TheText_HeadingAndLines()
    {
        using var f = new ScanFixture();
        var s = DryRun(f, $"client_secret: {M1}\ntoken_url: {IdpToken}\n", "text", M1, IdpToken);

        Assert.True(s.Text.Out.Contains("\nPossibly settings (left in the file, not stored as secrets; the rule shown lets the operator keep one as a field on the secret beside it):\n",
            StringComparison.Ordinal), "heading");
        Assert.True(s.Text.Out.Contains("\n  a.yaml line 2: token_url@1 (url)\n", StringComparison.Ordinal), "setting line");
        Assert.True(!s.Text.Out.Contains("line 2  token_url", StringComparison.Ordinal), "the setting has an item line");
    }

    /// <summary>
    /// GLM final review I3: a setting that is never-suggest only by a redacted path segment (<c>zq9seg</c> is a no-hit value
    /// elsewhere, so an N member) is still suggested, with no rule and the no-rule note.
    /// </summary>
    [Fact]
    public void ANeverSuggestSetting_IsSuggestedWithTheNoRuleNote()
    {
        using var f = new ScanFixture();
        var s = DryRun(f, $"token: {M2}\nplain: zq9seg\nzq9seg:\n  token_url: {IdpToken}\n", "no rule", M2, "zq9seg", IdpToken);

        var setting = Assert.Single(s.Settings);
        Assert.True(setting.GetProperty("line").GetInt32() == 4, "another line");
        Assert.True(setting.GetProperty("rule").ValueKind is JsonValueKind.Null, "a rule");
        Assert.True(setting.GetProperty("ruleNote").GetString() == "(no rule can be printed for this location)", "rule note");
        Assert.True(s.Items.All(i => i.GetProperty("line").GetInt32() != 4), "the setting is an item");
    }

    // ---------------------------------------------------------------- stored as today

    [Theory]
    [InlineData("token_url: https://idp.example.com/cb?t=abc")]
    [InlineData("token_url: https://idp.example.com/cb#frag")]
    [InlineData("token_url: https://user@idp.example.com/token")]
    [InlineData("token_ttl: aB3dE6gH9jK2mN5pQ8rStU7v")]
    [InlineData("webhook_url: https://chat.internal/incoming/x")]
    public void StoredAsToday(string row)
    {
        using var f = new ScanFixture();
        var s = DryRun(f, $"token: {M2}\n{row}\n", row, [M2, .. Checked(row)]);

        Assert.True(s.Action(2) == "converted", row + ": not converted");
        Assert.Empty(s.Settings);
    }

    /// <summary>
    /// Brief B6c (#580), item 1: <c>pin_length: 6</c> was a row of <see cref="StoredAsToday"/>; under a PIN word the setting
    /// rule is off, so a number under the quantity word <c>length</c> is a count: silenced, neither stored nor suggested.
    /// </summary>
    [Fact]
    public void APinLength_IsSilencedAsACount()
    {
        using var f = new ScanFixture();
        var s = DryRun(f, $"token: {M2}\npin_length: 6\n", "pin_length: 6", M2);

        Assert.True(s.Action(1) == "converted", "the token: not converted");
        Assert.DoesNotContain(s.Items, i => i.GetProperty("line").GetInt32() == 2);
        Assert.Empty(s.Settings);
    }

    // ---------------------------------------------------------------- demotion

    [Fact]
    public void AVaultValueInTheUrl_Demotes()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("secretword", "ingest", "held");
        var s = DryRun(f, "token_url: https://idp.example.com/secretword\n", "vault value", "secretword", "https://idp.example.com/secretword");

        Assert.True(s.Action(1) == "converted", "not converted");
        Assert.Empty(s.Settings);
    }

    [Fact]
    public void APlannedValue_IsF()
    {
        using var f = new ScanFixture();
        var s = DryRun(f, "token: b5b-mark-13.example.com\nauth_host: b5b-mark-13.example.com\n", "planned", "b5b-mark-13.example.com");

        Assert.True(s.Action(1) == "converted" && s.Action(2) == "converted", "not both converted");
        Assert.Empty(s.Settings);
    }

    /// <summary>
    /// MiMo r3 N2, GLM r3 I1: <c>secretword2_token_url</c> is demoted by its key path (pass 1), then
    /// <c>mirror_token_url</c> by the first's stored value (pass 2). The key token holds <c>secretword2</c>: one elsewhere item.
    /// </summary>
    [Fact]
    public void TheFixedPoint_DemotesASettingByAnother()
    {
        using var f = new ScanFixture();
        // Brief B5f (#557), item A: only a secret-like value's repeats are listed; the vault's value is one.
        f.Machine.Ok("secretword2", "ingest", "a-password");
        const string Yaml = "password: secretword2\nauth:\n  secretword2_token_url: https://idp.example.com/zzz\nmirror_token_url: https://idp.example.com/zzz\n";
        var s = DryRun(f, Yaml, "fixed point", "secretword2", "https://idp.example.com/zzz");

        var values = s.Items.Where(i => i.GetProperty("action").GetString() != "left-in-place"
            || i.GetProperty("reason").GetString() != "elsewhere").ToList();
        Assert.True(s.Action(1) == "converted", "password");
        Assert.True(values.Any(i => i.GetProperty("line").GetInt32() == 3 && i.GetProperty("action").GetString() == "converted"), "the key-path URL");
        Assert.True(s.Action(4) == "converted", "mirror_token_url is not converted");
        Assert.True(values.Count == 3, "other items");
        var elsewhere = Assert.Single(s.Items, i => i.TryGetProperty("reason", out var r) && r.GetString() == "elsewhere");
        Assert.True(elsewhere.GetProperty("line").GetInt32() == 3, "the elsewhere item is not the key token");
        Assert.Empty(s.Settings);
        Assert.True(s.Json.Exit == 3, "exit");
    }

    [Fact]
    public void Elsewhere_BeatsSetting()
    {
        SettingShapes.DemoteForTests = false;
        using var f = new ScanFixture();
        // Brief B5f (#557), item A: only a secret-like value's repeats are listed; the vault's value is one.
        f.Machine.Ok("secretwordthree", "ingest", "a-password");
        var s = DryRun(f, "password: secretwordthree\ntoken_url: https://idp.example.com/secretwordthree\n", "elsewhere beats setting", "secretwordthree", "https://idp.example.com/secretwordthree");

        var item = Assert.Single(s.Items, i => i.GetProperty("line").GetInt32() == 2);
        Assert.True(item.GetProperty("action").GetString() == "left-in-place" && item.GetProperty("reason").GetString() == "elsewhere", "not elsewhere");
        Assert.Empty(s.Settings);
    }

    // ---------------------------------------------------------------- attach

    [UnixFact(Unix)]
    public void WouldAttach_UnderTheSuggestion()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        var s = DryRun(f, Chart, "would attach", "q9z-secret-1", Url);

        var lines = s.Text.Out.Split('\n').ToList();
        var setting = lines.FindIndex(l => l == "  a.yaml line 2: token_url@1 (url)");
        Assert.True(setting > 0, "no setting line");
        Assert.True(lines[setting + 1].StartsWith("    sudo tswap extract rule add attach-setting '", StringComparison.Ordinal), "no rule line");
        Assert.True(lines[setting + 2] == "      would attach (if the value is the one typed at rule add) to a-token as field token_url", "no would-attach line under it");
        Assert.True(WouldAttachLines(s.Text.Out) == 1, "would-attach lines");
        var would = Assert.Single(s.Items, i => i.GetProperty("action").GetString() == "would-attach");
        Assert.True(would.GetProperty("keyPath").GetString() == "token_url" && would.GetProperty("name").GetString() == "a-token", "would-attach item");
        Assert.True(s.Items.Count == 2, "items");
    }

    /// <summary>
    /// Ruled by the orchestrator, 2026-12-13 (ruling A): a setting on a marker-text line keeps today's stored outcome
    /// (left in place, <c>marker-text</c>), is never suggested, and an attach entry at it still attaches.
    /// </summary>
    [Fact]
    public void AMarkerTextLine_IsStoredNotSuggested()
    {
        using var f = new ScanFixture();
        var s = DryRun(f, $"token: {M2}\ntoken_url: https://a.example  # tswap: x\n", "marker text", M2, "https://a.example");

        Assert.True(s.Action(2) == "left-in-place" && s.At(2).GetProperty("reason").GetString() == "marker-text", "not left in place (marker-text)");
        Assert.Empty(s.Settings);
    }

    [UnixFact(Unix)]
    public void AMarkerTextLine_StillAttaches()
    {
        using var f = new ScanFixture();
        Plant(f, "https://a.example");
        f.Write("a.yaml", $"token: {M2}\ntoken_url: https://a.example  # tswap: x\n");

        var run = f.Run("--json", "a.yaml");

        var report = JsonDocument.Parse(run.Out).RootElement;
        Assert.True(Assert.Single(ItemsAt(report, "token_url")).GetProperty("action").GetString() == "attached", "not attached");
        Assert.True(Field(f, "a-token", "token_url") == "https://a.example", "no field");
        Assert.Empty(report.GetProperty("possiblySettings").EnumerateArray());
        ExtractVaultTests.NoValue(run, "marker text attaches", M2, "https://a.example");
    }

    // ---------------------------------------------------------------- GLM final review C2: never-suggest agrees with the demotion

    /// <summary><c>auth_host</c> equals the suspicious <c>webhook_name</c>'s value, so it is demoted (stored, K only).</summary>
    private const string BesideSuspicious = "token: q9z-secret-1\nwebhook_name: idp.example.com\nauth_host: idp.example.com\n";

    /// <summary><c>mirror_token_url</c> is demoted on pass 2 by the value the pass-1 demoted setting stores.</summary>
    private const string FixedPoint = "password: secretword2\nauth:\n  secretword2_token_url: https://idp.example.com/zzz\nmirror_token_url: https://idp.example.com/zzz\n";

    [UnixTheory(Unix)]
    [InlineData("beside a suspicious value", BesideSuspicious, "idp.example.com", "auth_host@1", "auth_host")]
    [InlineData("demoted on pass 2", FixedPoint, "https://idp.example.com/zzz", "mirror_token_url@1", "mirror_token_url")]
    public void ADemotedSetting_IsNeverSuggest_AndNeverWouldAttach(string row, string yaml, string value, string keyPart, string key)
    {
        using var f = new ScanFixture();
        Plant(f, value, keyPart);
        var s = DryRun(f, yaml, row, "q9z-secret-1", "secretword2", value);

        Assert.True(Notes(s.Report).Contains(("attach-refused", "never-suggest")), row + ": no never-suggest note");
        Assert.True(s.Items.All(i => i.GetProperty("action").GetString() != "would-attach"), row + ": would attach");
        Assert.True(ItemsAt(s.Report, key).Any(i => i.GetProperty("action").GetString() == "converted"), row + ": not converted");
        Assert.True(WouldAttachLines(s.Text.Out) == 0, row + ": a would-attach line");
    }

    [LinuxFact]
    public void ADemotedSetting_RuleAddRefuses()
    {
        foreach (var (row, yaml, keyPart) in new[] { ("beside a suspicious value", BesideSuspicious, "auth_host@1"), ("demoted on pass 2", FixedPoint, "mirror_token_url@1") })
        {
            using var f = new LocationFixture();
            f.Write("a.yaml", yaml);
            var r = f.Read(f.Location("a.yaml", keyPart));
            Assert.True(r.Error is not null, row + ": not refused");
            Assert.True(r.Error!.Message.EndsWith(": " + ReportTemplates.LocationRefusalTexts["never-suggest"] + ". Nothing was recorded.",
                StringComparison.Ordinal), row + ": another text");
        }
    }

    /// <summary>
    /// The real run GLM verified: with a matching entry at <c>auth_host</c>, no field holds the value and nothing is attached;
    /// the demoted setting gets its stored outcome (converted, as every never-suggest refusal of a stored item does).
    /// </summary>
    [UnixFact(Unix)]
    public void ADemotedSetting_RealRun_NeverAttaches()
    {
        using var f = new ScanFixture();
        Plant(f, "idp.example.com", "auth_host@1");
        f.Write("a.yaml", BesideSuspicious);

        var run = f.Run("--json", "a.yaml");
        var report = JsonDocument.Parse(run.Out).RootElement;

        Assert.True(Notes(report).Contains(("attach-refused", "never-suggest")), "no never-suggest note");
        Assert.True(ScanFixture.Items(report).All(i => i.GetProperty("action").GetString() != "attached"), "attached");
        Assert.True(Field(f, "a-token", "auth_host") is null, "a field holds the value");
        Assert.True(!Text(f).Contains("auth_host: idp.example.com\n", StringComparison.Ordinal), "the value is left in the file, not stored");
        Assert.Contains("a-auth_host", Names(f));
        ExtractVaultTests.NoValue(run, "demoted real run", "q9z-secret-1", "idp.example.com");
    }

    [Fact]
    public void ARealRun_KeepsTheSettingInTheFile()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", $"client_secret: {M1}\ntoken_url: {IdpToken}\n");

        var run = f.Run("a.yaml");

        Assert.True(run.Exit == 0, "exit");
        Assert.True(Text(f).EndsWith("\ntoken_url: " + IdpToken + "\n", StringComparison.Ordinal), "token_url changed");
        Assert.True(Names(f).SequenceEqual(["a-client_secret"]), "the vault holds another record");
        ExtractVaultTests.NoValue(run, "real run", M1, IdpToken);
    }

    [UnixFact(Unix)]
    public void ARealRun_Attaches_WhenTheMacMatches()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        f.Write("a.yaml", Chart);

        var run = f.Run("a.yaml");

        Assert.True(run.Exit == 0, "exit");
        Assert.True(Field(f, "a-token", "token_url") == Url, "not attached");
        Assert.True(Text(f).EndsWith("\ntoken_url: " + Url + "\n", StringComparison.Ordinal), "token_url changed");
        Assert.True(!Names(f).Contains("a-token_url"), "stored");
        NoValue(run, "attached", "q9z-secret-1", Url);
    }

    [UnixFact(Unix)]
    public void ARealRun_ValueChanged_LeavesItInTheFile()
    {
        using var f = new ScanFixture();
        Plant(f, "https://auth.example.com/other");
        f.Write("a.yaml", Chart);

        var run = f.Run("--json", "a.yaml");

        Assert.Contains(("attach-refused", "value-changed"), Notes(JsonDocument.Parse(run.Out).RootElement));
        Assert.True(Text(f).EndsWith("\ntoken_url: " + Url + "\n", StringComparison.Ordinal), "token_url changed");
        Assert.True(!Names(f).Contains("a-token_url"), "stored");
        Assert.Null(Field(f, "a-token", "token_url"));
        NoValue(run, "value changed", "q9z-secret-1", Url);
    }
}
