using System.Text.Json;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B6c (#580), item 4 (row 1): a stored block's inner secrets are redacted as a flagged block's are. A literal or
/// folded YAML block a value rule already matches (stored, left in place as <c>block</c>) is read by
/// <c>EmbeddedConfig.Judge</c> too, and the inner values it returns join S through member-only key judgements; the block's
/// own judgement doesn't change. So a key elsewhere equal to an inner value is <c>[key]</c> in a key path and <c>key</c>
/// in a name, the advice falls back to "move it out", and a setting under such a key is still a suggestion with its
/// location redacted and its rule line withheld. Text and --json, with no value in any output. Brief B6d (#580), the
/// owner's decision of 2026-12-23: a short inner value (fewer than 8 characters, or all digits, once unwrapped) is a
/// plain member instead and does not hide an ordinary key name (<see cref="ShortInnerValueTests"/>); the inner values
/// here are long.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class StoredBlockInnerValueTests
{
    private const string Inner = "Zq9hyuaf-hunter!";
    private const string Block = "application.yml: |\n  db_password=" + Inner + "\n  host=db.example.com\n";
    private const string Other = "zq-other-block-77";
    private const string Url = "https://auth.zqsetting.example";
    private const string Sibling = "zq-sibling-pw-77";

    /// <summary>Every form of the inner value an output could hold: whole, without its '!', and lower case (a name's).</summary>
    private static readonly string[] Values = [Inner, "Zq9hyuaf-hunter", "zq9hyuaf-hunter", Other, Sibling, DetectionTests.Ghp];

    private sealed record Scan((int Exit, string Out, string Err) Text, JsonElement Report);

    private static Scan DryRun(ScanFixture f, string row)
    {
        var text = f.Run("--dry-run", "a.yaml", "b.yaml");
        var json = f.Run("--dry-run", "--json", "a.yaml", "b.yaml");
        ExtractVaultTests.NoValue(text, row + " (text)", Values);
        ExtractVaultTests.NoValue(json, row + " (json)", Values);
        return new Scan(text, JsonDocument.Parse(json.Out).RootElement.Clone());
    }

    private static string? S(JsonElement e, string name) => e.TryGetProperty(name, out var p) && p.ValueKind is JsonValueKind.String ? p.GetString() : null;

    private static JsonElement ItemAt(Scan scan, string path, int line) =>
        ScanFixture.Items(scan.Report).Single(i => S(i, "path") == path && i.GetProperty("line").GetInt32() == line);

    [Fact]
    public void AKeyEqualToAStoredBlocksInnerValue_IsRedacted_InTheKeyPathTheNameAndTheAdvice()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Block);
        f.Write("b.yaml", $"{Inner}: |\n  {DetectionTests.Ghp}\n");
        var scan = DryRun(f, "stored block, key elsewhere");

        // The block itself is unchanged: stored, left in place as a block.
        var block = ItemAt(scan, "a.yaml", 1);
        Assert.Equal("left-in-place", S(block, "action"));
        Assert.Equal("block", S(block, "reason"));
        Assert.Equal("a-application-yml", S(block, "name"));
        var item = ItemAt(scan, "b.yaml", 1);
        Assert.Equal("[key]", S(item, "keyPath"));
        Assert.Equal("b-key", S(item, "name"));
        // The advice falls back to "move it out": no edit line, whose key would print.
        Assert.Contains("  ⚠ line 1  [key] -> b-key: plaintext secret would be left in place (would be stored). A literal or folded block "
            + "tswap can't write back yet. Move it out by hand, before anything else reads this file.\n", scan.Text.Out, StringComparison.Ordinal);
    }

    [UnixFact("the rule line holds a full location, a POSIX path")]
    public void ASettingUnderSuchAKey_IsStillASuggestion_WithItsLocationRedactedAndItsRuleWithheld()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Block);
        f.Write("b.yaml", $"{Inner}:\n  password: {Sibling}\n  token_url: {Url}\n");
        var scan = DryRun(f, "stored block, setting under the key");

        var setting = Assert.Single(scan.Report.GetProperty("possiblySettings").EnumerateArray());
        Assert.Equal("[key].token_url", S(setting, "keyPath"));
        Assert.Equal(JsonValueKind.Null, setting.GetProperty("rule").ValueKind);
        Assert.Equal("(no rule can be printed for this location)", S(setting, "ruleNote"));
        Assert.StartsWith("s-", S(setting, "id"), StringComparison.Ordinal);
        Assert.Contains("  b.yaml line 3: [key].token_url@1 (url)\n", scan.Text.Out, StringComparison.Ordinal);
        Assert.Contains("(no rule can be printed for this location)", scan.Text.Out, StringComparison.Ordinal);
        Assert.DoesNotContain("attach-setting", scan.Text.Out, StringComparison.Ordinal);
    }

    /// <summary>
    /// The B6c final review: the same runs under <c>-v</c> (text and --json), whose explanations and silenced lines name
    /// key words, exclusion words and equal values: no inner value, in any form, on stdout or stderr. A Fact: nothing here
    /// reads the setting's rule line (the one part that differs off Unix, where no full location is printed), and the
    /// rest (judgements, redaction, -v explanations, silenced values, display paths) is the same on every platform.
    /// </summary>
    [Fact]
    public void UnderVerbose_NoInnerValue_IsPrinted()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Block);
        f.Write("b.yaml", $"{Inner}: |\n  {DetectionTests.Ghp}\nzqother:\n  {Inner}:\n    password: {Sibling}\n    token_url: {Url}\n    db_password: none\n");
        f.Machine.Verbose = true;
        var scan = DryRun(f, "stored block, -v");

        // -v is on: the items carry their explanations and the silenced value is listed.
        Assert.All(ScanFixture.Items(scan.Report), i => Assert.True(i.TryGetProperty("why", out _), "an item without why"));
        Assert.Contains(scan.Report.GetProperty("silenced").EnumerateArray(), v => S(v, "keyPath") == "zqother.[key].db_password");
        Assert.Contains("silenced", scan.Text.Out, StringComparison.Ordinal);
        Assert.Equal("[key]", S(ItemAt(scan, "b.yaml", 1), "keyPath"));
    }

    /// <summary>
    /// A stored block whose inner values aren't secret-like (no secret-named key) changes nothing: the setting's key path
    /// prints whole on every platform. Its rule line holds a full location, which is a POSIX path: on Windows the file's
    /// real path is <c>Path.GetFullPath</c>'s (<c>ExtractFileFacts.RealPath</c>), which <c>AttachEntry.Print</c> refuses
    /// (<c>AttachEntry.LocationReason</c>: a file must start with '/'), so <c>SettingShapes</c> prints no rule there, only
    /// the no-rule note (the CI failure on windows-latest).
    /// </summary>
    [Fact]
    public void AStoredBlockWithNoSecretLikeInnerValue_ChangesNothing()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "application.yml: |\n  db_host=Zq9hyuaf-hunter!\n  port=5432\n");
        f.Write("b.yaml", $"{Inner}:\n  password: {Sibling}\n  token_url: {Url}\n");
        var text = f.Run("--dry-run", "--json", "a.yaml", "b.yaml");
        var report = JsonDocument.Parse(text.Out).RootElement;
        var setting = Assert.Single(report.GetProperty("possiblySettings").EnumerateArray());
        Assert.Equal($"{Inner}.token_url", S(setting, "keyPath"));
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal(JsonValueKind.Null, setting.GetProperty("rule").ValueKind);
            Assert.Equal("(no rule can be printed for this location)", S(setting, "ruleNote"));
        }
        else
            Assert.Contains("attach-setting", S(setting, "rule"), StringComparison.Ordinal);
    }

    /// <summary>An ordinary key equal to no inner value prints as today.</summary>
    [Fact]
    public void AKeyEqualToNoInnerValue_PrintsAsToday()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Block);
        f.Write("b.yaml", $"zqplainkey:\n  password: |\n    {Other}\n");
        var json = f.Run("--dry-run", "--json", "a.yaml", "b.yaml");
        ExtractVaultTests.NoValue(json, "ordinary key", Inner, Other);
        var item = ScanFixture.Items(JsonDocument.Parse(json.Out).RootElement).Single(i => S(i, "path") == "b.yaml");
        Assert.Equal("zqplainkey.password", S(item, "keyPath"));
        Assert.Equal("b-zqplainkey-password", S(item, "name"));
    }
}
