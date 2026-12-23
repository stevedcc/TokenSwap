using System.Text.Json;
using TswapCli;
using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B6b-3 (#580), item 2: <c>tswap -v extract</c> names what decided each item and each silenced value: the cell row
/// and an override row, a pass, or <c>judge.key</c> / <c>judge.comment</c>; in text as a suffix of the <c>why:</c> line
/// (<c>; rows: &lt;cell&gt; &gt; &lt;decider&gt;</c>), in <c>--json</c> as <c>cellRow</c>, <c>decidedBy</c> and <c>facts</c>.
/// Every row checks that no value reaches stdout or stderr.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExplainRowsTests : IDisposable
{
    public void Dispose()
    {
        ExtractWrite.BeforeRereadForTests = null;
        DirectoryOwnerMatcher.ReplaceCallsForTests = null;
    }

    private sealed record Scan((int Exit, string Out, string Err) Text, JsonElement Report);

    private static Scan Verbose(ScanFixture f, string row, string[] values, params string[] args)
    {
        f.Machine.Verbose = true;
        var text = f.Run(args);
        var json = f.Run(["--json", .. args]);
        ExtractVaultTests.NoValue(text, row + " (text)", values);
        ExtractVaultTests.NoValue(json, row + " (json)", values);
        return new Scan(text, JsonDocument.Parse(json.Out).RootElement.Clone());
    }

    /// <summary>The why object's three new fields: cellRow (or -), decidedBy, facts (or -).</summary>
    private static string Rows(JsonElement owner)
    {
        var why = owner.GetProperty("why");
        var cell = why.TryGetProperty("cellRow", out var c) ? c.GetString() : "-";
        var facts = why.TryGetProperty("facts", out var fs) ? string.Join(",", fs.EnumerateArray().Select(x => x.GetString())) : "-";
        return $"{cell}|{why.GetProperty("decidedBy").GetString()}|{facts}";
    }

    private static JsonElement ItemAt(Scan scan, int line) => ScanFixture.Items(scan.Report).Single(i => i.GetProperty("line").GetInt32() == line);

    private static void HasSuffix(Scan scan, string suffix) =>
        Assert.True(scan.Text.Out.Split('\n').Any(l => l.TrimStart().StartsWith("why", StringComparison.Ordinal) && l.EndsWith(suffix, StringComparison.Ordinal)
                || l.Contains(": silenced: ", StringComparison.Ordinal) && l.EndsWith(suffix, StringComparison.Ordinal)),
            $"no why or silenced line ending '{suffix}':\n{scan.Text.Out}");

    [Fact]
    public void AFirstJudgementKept_IsOverrideKeep_WithItsCellRowAndFacts()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "apiToken: zq-k-value-77\n");
        var scan = Verbose(f, "keep", ["zq-k-value-77"], "--dry-run", "a.yaml");
        Assert.Contains("      why: key word \"token\" (K); rows: cell.none.k > override.keep\n", scan.Text.Out, StringComparison.Ordinal);
        Assert.Equal("cell.none.k|override.keep|hits-exactly-k,row-is-none,setting-outcome", Rows(ItemAt(scan, 1)));
    }

    [Fact]
    public void ASetting_IsOverrideSetting()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "token_url: https://auth.zqsetting.example\n");
        var scan = Verbose(f, "setting", ["auth.zqsetting.example"], "--dry-run", "a.yaml");
        HasSuffix(scan, "; rows: cell.none.k > override.setting");
        var setting = scan.Report.GetProperty("possiblySettings").EnumerateArray().Single();
        Assert.Equal("cell.none.k|override.setting|hits-exactly-k,row-is-none,setting-outcome,is-setting", Rows(setting));
    }

    [UnixFact("full locations are POSIX paths")]
    public void AChosenValue_IsOverrideChosen_WithTheChosenCell()
    {
        using var f = new ScanFixture();
        const string Random = "Zq8vR2mW7kT4pX9nB3sL6yH1";
        f.Write("a.yaml", $"note: {Random}\n");
        var scan = Verbose(f, "chosen", [Random], "--dry-run", "--convert", f.Root + "/a.yaml#note@1", "a.yaml");
        HasSuffix(scan, "; rows: cell.none.chosen > override.chosen");
        Assert.Equal("cell.none.chosen|override.chosen|row-is-none,setting-outcome,chosen", Rows(ItemAt(scan, 1)));
    }

    [Fact]
    public void AChosenSuggestion_IsOverrideChosenSuggestion()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "token_url: https://auth.zqsetting.example\n");
        f.Machine.Verbose = false;
        var dry = JsonDocument.Parse(f.Run("--dry-run", "--json", "a.yaml").Out).RootElement;
        var id = dry.GetProperty("possiblySettings").EnumerateArray().Single().GetProperty("id").GetString()!;
        var scan = Verbose(f, "chosen suggestion", ["auth.zqsetting.example"], "--dry-run", "--convert", id, "a.yaml");
        HasSuffix(scan, "; rows: cell.none.k > override.chosen-suggestion");
        Assert.Equal("cell.none.k|override.chosen-suggestion|hits-exactly-k,row-is-none,setting-outcome,is-setting,chosen-suggestion",
            Rows(ItemAt(scan, 1)));
    }

    [Fact]
    public void ARevivedSetting_IsOverrideRevived()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("zqrevivevaultlong", "ingest", "stored");
        f.Write("a.yaml", "token_url: https://zqrevivevaultlong.example.com/token\n");
        var scan = Verbose(f, "revived", ["zqrevivevaultlong"], "--dry-run", "a.yaml");
        HasSuffix(scan, "; rows: cell.none.k > override.revived");
        Assert.Equal("cell.none.k|override.revived|hits-exactly-k,row-is-none,setting-outcome,is-setting,revived", Rows(ItemAt(scan, 1)));
    }

    [Fact]
    public void AnEnvNameHold_IsOverrideEnvName()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("DB_PASSWORD", "ingest", "env-name");
        f.Write("a.yaml", "environment:\n  - DB_PASSWORD=zq-env-value-77\n");
        var scan = Verbose(f, "env name", ["zq-env-value-77"], "--dry-run", "a.yaml");
        var item = ItemAt(scan, 2);
        Assert.Equal("position", item.GetProperty("reason").GetString());
        Assert.Equal("cell.none.k|override.env-name|hits-exactly-k,row-is-none,setting-outcome,env-name-known", Rows(item));
        HasSuffix(scan, "; rows: cell.none.k > override.env-name");
    }

    [Fact]
    public void ASilencedValue_NamesItsSilencerRow()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password_delay: 30s\n");
        var scan = Verbose(f, "silenced", [], "--dry-run", "a.yaml");
        Assert.Contains("  · line 1  password_delay: silenced: key word \"password\" (K); a K-only silencer: a duration; rows: cell.none.k > override.silence.duration\n",
            scan.Text.Out, StringComparison.Ordinal);
        var silenced = scan.Report.GetProperty("silenced").EnumerateArray().Single();
        Assert.Equal("cell.none.k|override.silence.duration|hits-exactly-k,row-is-none,setting-outcome,duration", Rows(silenced));
    }

    [Fact]
    public void AKeyItem_AndACommentItem_AreJudgeKeyAndJudgeComment()
    {
        using var f = new ScanFixture();
        var ghp = DetectionTests.Ghp;
        f.Write("a.yaml", $"# db: postgres://u:zqcommentpw@h/db\n{ghp}: x\n");
        var scan = Verbose(f, "key and comment", [ghp, "zqcommentpw"], "--dry-run", "a.yaml");
        Assert.Equal("-|judge.comment|-", Rows(ItemAt(scan, 1)));
        Assert.Equal("-|judge.key|-", Rows(ItemAt(scan, 2)));
        HasSuffix(scan, "; rows: judge.comment");
        HasSuffix(scan, "; rows: judge.key");
    }

    [Fact]
    public void AnEmbeddedConfiguration_IsPassEmbeddedConfig()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "extraConfig: |\n  password: zq-embed-value-77\n");
        var scan = Verbose(f, "embedded", ["zq-embed-value-77"], "--dry-run", "a.yaml");
        Assert.Equal("-|pass.embedded-config|-", Rows(ItemAt(scan, 1)));
        HasSuffix(scan, "; rows: pass.embedded-config");
    }

    [Fact]
    public void AHeldRepeat_IsPassHeldRepeat_WithItsCellRow()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "apiToken: \"30\"\nprobe:\n  initialDelaySeconds: 30\n");
        var scan = Verbose(f, "held", [], "--dry-run", "a.yaml");
        var rows = Rows(ItemAt(scan, 3));
        Assert.StartsWith("cell.", rows, StringComparison.Ordinal);
        Assert.Contains("|pass.held-repeat|", rows, StringComparison.Ordinal);
        HasSuffix(scan, " > pass.held-repeat");
    }

    [Fact]
    public void ASetAsideValue_IsPassSetAside_WithItsCellRow()
    {
        using var f = new ScanFixture();
        ExtractVaultTests.SetAsideOn(f, "db-pass", aside: "hunter2-aside", current: "hunter2-current");
        f.Write("a.yaml", "password: hunter2-aside\n");
        var scan = Verbose(f, "set aside", ["hunter2-aside", "hunter2-current"], "--dry-run", "a.yaml");
        Assert.Equal("cell.none.k|pass.set-aside|hits-exactly-k,row-is-none,setting-outcome", Rows(ItemAt(scan, 1)));
        HasSuffix(scan, "; rows: cell.none.k > pass.set-aside");
    }

    [Fact]
    public void ATypeConflict_IsPassTypeConflict()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("1234", "ingest", "pin-a");
        f.Machine.Ok("", "field", "set", "pin-a", "plain-type=str/str");
        f.Write("a.yaml", "pin: 1234\n");
        var scan = Verbose(f, "type conflict", ["1234"], "--dry-run", "a.yaml");
        var item = ItemAt(scan, 1);
        Assert.Equal("type-conflict", item.GetProperty("reason").GetString());
        Assert.Contains("|pass.type-conflict|", Rows(item), StringComparison.Ordinal);
        HasSuffix(scan, " > pass.type-conflict");
    }

    [Fact]
    public void AStyleNotExact_IsPassStyleNotExact()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "environment:\n  - 'DB_PASSWORD=a\tb'\n");
        var scan = Verbose(f, "style", [], "--dry-run", "a.yaml");
        var item = ItemAt(scan, 2);
        Assert.Equal("style-not-exact", item.GetProperty("reason").GetString());
        Assert.StartsWith("cell.none.k|pass.style-not-exact|", Rows(item), StringComparison.Ordinal);
        HasSuffix(scan, "; rows: cell.none.k > pass.style-not-exact");
    }

    [Fact]
    public void AnElsewhereItem_IsPassElsewhere()
    {
        using var f = new ScanFixture();
        var ghp = DetectionTests.Ghp;
        f.Write("a.yaml", $"token: {ghp}\n# was {ghp}\n");
        var scan = Verbose(f, "elsewhere", [ghp], "--dry-run", "a.yaml");
        Assert.Equal("-|pass.elsewhere|-", Rows(ItemAt(scan, 2)));
        HasSuffix(scan, "; rows: pass.elsewhere");
    }

    [Fact]
    public void AnUndecodableJsonString_IsPassUndecodable()
    {
        using var f = new ScanFixture();
        f.Write("a.json", "{\"blob\": \"x\\ud800y\"}");
        var scan = Verbose(f, "undecodable", [], "--dry-run", "a.json");
        Assert.Equal("-|pass.undecodable|-", Rows(ItemAt(scan, 1)));
        HasSuffix(scan, "; rows: pass.undecodable");
    }

    // ------------------------------------------------------------------ real runs

    [Fact]
    public void AChangedFile_IsPassChanged_WithItsCellRow()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: zq-changed-value-77\n");
        ExtractWrite.BeforeRereadForTests = _ => File.AppendAllText(path, "other: 1\n");
        f.Machine.Verbose = true;
        var text = f.Run("a.yaml");
        ExtractVaultTests.NoValue(text, "changed (text)", "zq-changed-value-77");
        Assert.Contains("      why: key word \"password\" (K); rows: cell.none.k > pass.changed\n", text.Out, StringComparison.Ordinal);
    }

    [Fact]
    public void AChangedFile_InJson_IsPassChanged()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: zq-changed-value-77\n");
        ExtractWrite.BeforeRereadForTests = _ => File.AppendAllText(path, "other: 1\n");
        f.Machine.Verbose = true;
        var json = f.Run("--json", "a.yaml");
        ExtractVaultTests.NoValue(json, "changed (json)", "zq-changed-value-77");
        var item = ScanFixture.Items(JsonDocument.Parse(json.Out).RootElement).Single();
        Assert.Equal("cell.none.k|pass.changed|hits-exactly-k,row-is-none,setting-outcome", Rows(item));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AFailedWrite_IsPassWriteFailed(bool json)
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: zq-failed-value-77\n");
        DirectoryOwnerMatcher.ReplaceCallsForTests = new FailingReplace();
        f.Machine.Verbose = true;
        var run = f.Run(json ? ["--json", "a.yaml"] : ["a.yaml"]);
        ExtractVaultTests.NoValue(run, "write-failed", "zq-failed-value-77");
        if (json)
            Assert.Equal("cell.none.k|pass.write-failed|hits-exactly-k,row-is-none,setting-outcome",
                Rows(ScanFixture.Items(JsonDocument.Parse(run.Out).RootElement).Single()));
        else
            Assert.Contains("      why: key word \"password\" (K); rows: cell.none.k > pass.write-failed\n", run.Out, StringComparison.Ordinal);
    }

    /// <summary>Every rename and replace fails, so the write fails with the target untouched.</summary>
    private sealed class FailingReplace : ReplaceCalls
    {
        public override int Rename(string source, string target) => 13;

        public override void Replace(string source, string target, string backup) => throw new IOException("b6b3");
    }
}
