using System.Text.Json;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5g (#557), item 1 (the owner's decision of 2026-12-15): a pure repeat (a value scalar that wouldn't be stored
/// without its F hit, and has no V, entropy, Kubernetes or C hit of its own) whose value is all digits or shorter than 8
/// characters is listed as an <c>elsewhere</c> item, never converted; and a setting is not revived by containing such a
/// value. Every row runs in text and --json and checks that no value (or, for a value too short to check, a sentinel in
/// the same file) reaches any output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ShortRepeatTests
{
    /// <summary>Stands in for values too short to check (30, 3000): stored by its own key word, never printed.</summary>
    private const string Sentinel = "zqsentinel_password: zq-sentinel-value-77\n";
    private const string SentinelValue = "zq-sentinel-value-77";

    private sealed record Row(int Line, string KeyPath, string Action, string? Reason, string? Reused);

    private sealed record Scan(List<Row> Items, List<string> Settings, (int Exit, string Out, string Err) Text, int JsonExit, JsonElement Report);

    private static Scan Run(ScanFixture f, string row, string[] values, params string[] args)
    {
        var text = f.Run(["--dry-run", .. args]);
        var json = f.Run(["--dry-run", "--json", .. args]);
        ExtractVaultTests.NoValue(text, row + " (text)", values);
        ExtractVaultTests.NoValue(json, row + " (json)", values);
        var report = JsonDocument.Parse(json.Out).RootElement.Clone();
        static string? S(JsonElement e, string name) => e.TryGetProperty(name, out var p) && p.ValueKind is JsonValueKind.String ? p.GetString() : null;
        var items = ScanFixture.Items(report).Where(i => S(i, "keyPath") != "zqsentinel_password")
            .Select(i => new Row(i.GetProperty("line").GetInt32(), S(i, "keyPath")!, S(i, "action")!, S(i, "reason"), S(i, "reused"))).ToList();
        var settings = report.GetProperty("possiblySettings").EnumerateArray().Select(s => S(s, "keyPath")!).ToList();
        return new Scan(items, settings, text, json.Exit, report);
    }

    private static Scan Yaml(ScanFixture f, string row, string yaml, params string[] values)
    {
        f.Write("a.yaml", yaml + Sentinel);
        return Run(f, row, [.. values, SentinelValue], "a.yaml");
    }

    private static Row Converted(int line, string keyPath, string reused) => new(line, keyPath, "converted", null, reused);

    private static Row Listed(int line, string keyPath) => new(line, keyPath, "left-in-place", ItemReasons.Elsewhere, null);

    // ------------------------------------------------------------------ the safety net

    /// <summary>The brief's minimal probe: line 1 converted, its two numeric repeats listed (exit 3), never converted.</summary>
    [Fact]
    public void TheProbe_ConvertsLineOne_AndListsTheRepeats()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "probe", "apiToken: \"30\"\nprobe:\n  initialDelaySeconds: 30\n  other: 30\n");

        Assert.Equal([Converted(1, "apiToken", "new"), Listed(3, "probe.initialDelaySeconds"), Listed(4, "probe.other")], scan.Items);
        Assert.True(scan.Text.Exit == 3 && scan.JsonExit == 3, "exit");
        Assert.Contains("  ⚠ a-apitoken: repeated 2 times elsewhere (lines 3, 4): plaintext secret would be left in place (would be stored). " +
            ReportTemplatesText.Elsewhere, scan.Text.Out, StringComparison.Ordinal);
        Assert.Equal(2, ScanFixture.Items(scan.Report).Count(i => i.TryGetProperty("repeats", out var n) && n.ValueKind is JsonValueKind.Number && n.GetInt32() == 2));
    }

    /// <summary>With -v, a held repeat says why: its F reference, and that it is short or all digits.</summary>
    [Fact]
    public void TheProbe_WithVerbose_ExplainsTheHeldRepeat()
    {
        using var f = new ScanFixture();
        f.Machine.Verbose = true;
        var scan = Yaml(f, "probe -v", "apiToken: \"30\"\nprobe:\n  initialDelaySeconds: 30\n  other: 30\n");

        Assert.Contains("      why, line 3: equal to the value stored at a.yaml:1:11; short or all digits, so this repeat isn't converted on that match alone; rows: cell.none.f > pass.held-repeat\n",
            scan.Text.Out, StringComparison.Ordinal);
        var why = ScanFixture.Items(scan.Report).Single(i => i.GetProperty("line").GetInt32() == 3).GetProperty("why");
        Assert.Equal("short-repeat", why.GetProperty("basis").GetString());
        Assert.Equal(["f"], why.GetProperty("hits").EnumerateArray().Select(h => h.GetString()!));
    }

    /// <summary>Its own count silencer would silence it: the repeat is listed.</summary>
    [Fact]
    public void ARepeatItsOwnSilencerSilences_IsListed()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "expiration", "apiToken: \"3600\"\ntokenExpiration: 3600\n");
        Assert.Equal([Converted(1, "apiToken", "new"), Listed(2, "tokenExpiration")], scan.Items);
    }

    /// <summary>A setting on its own (tokenPort): the repeat is listed, not converted.</summary>
    [Fact]
    public void ARepeatThatIsASettingOnItsOwn_IsListed()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "port", "apiToken: \"30\"\ntokenPort: 30\n");
        Assert.Equal([Converted(1, "apiToken", "new"), Listed(2, "tokenPort")], scan.Items);
        Assert.Empty(scan.Settings);
    }

    /// <summary>Order doesn't matter: the occurrence stored on its own hits converts, the earlier repeat is listed.</summary>
    [Fact]
    public void Order_TheOwnHitOccurrenceConverts_WhicheverComesFirst()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "order", "replicas: 1234567890\napiKey: 1234567890\n", "1234567890");
        Assert.Equal([Listed(1, "replicas"), Converted(2, "apiKey", "new")], scan.Items);
    }

    [Fact]
    public void ASevenLetterRepeat_IsListed()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "hunter2", "password: hunter2\nother: hunter2\n", "hunter2");
        Assert.Equal([Converted(1, "password", "new"), Listed(2, "other")], scan.Items);
    }

    [Theory]
    [InlineData("abcdefg", true)]
    [InlineData("abcdefgh", false)]
    [InlineData("-30", true)]
    [InlineData("3.5", true)]
    [InlineData("1234567890", true)]
    [InlineData("-12345678.25", true)]
    [InlineData("1234-5678", false)]
    // The final review's fix 3: digits are char.IsDigit's, not ASCII only (a long Devanagari number).
    [InlineData("\u0967\u0968\u0969\u096A\u096B\u096C\u096D\u096E\u096F\u0966", true)]
    public void Boundaries(string value, bool listed)
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "boundary", $"password: \"{value}\"\nother: {value}\n", value.Length >= 4 ? [value] : []);
        Assert.Equal(Converted(1, "password", "new"), scan.Items[0]);
        Assert.Equal(listed ? Listed(2, "other") : Converted(2, "other", "run"), scan.Items[1]);
    }

    [Fact]
    public void AShortVaultValue_Repeated_IsListed()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("admin", "ingest", "stored");
        var scan = Yaml(f, "vault admin", "other: admin\n", "admin");
        Assert.Equal([Listed(1, "other")], scan.Items);
        Assert.Contains("  ⚠ stored: repeated 1 time elsewhere (line 1)", scan.Text.Out, StringComparison.Ordinal);
    }

    /// <summary>A short value chosen with --convert by its location, repeated: the repeat is listed.</summary>
    [UnixFact("full locations are POSIX paths")]
    public void AChosenShortValue_Repeated_IsListed()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "note: abc12\nother: abc12\n" + Sentinel);
        var scan = Run(f, "chosen", ["abc12", SentinelValue], "--convert", f.Root + "/a.yaml#note@1", "a.yaml");
        Assert.Equal([Converted(1, "note", "new"), Listed(2, "other")], scan.Items);
    }

    /// <summary>A pure repeat named with --convert by its location is stored by that choice (its own hit): converted.</summary>
    [UnixFact("full locations are POSIX paths")]
    public void APureRepeat_ChosenByItsLocation_Converts()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: abc12\nnote: abc12\n" + Sentinel);
        var scan = Run(f, "chosen repeat", ["abc12", SentinelValue], "--convert", f.Root + "/a.yaml#note@1", "a.yaml");
        Assert.Equal([Converted(1, "password", "new"), Converted(2, "note", "run")], scan.Items);
    }

    // ------------------------------------------------------------------ containment

    [Fact]
    public void ASettingHoldingAShortStoredValue_StaysASetting()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "contain value", "password: 30\ntokenPort: 3000\n");
        Assert.Equal([Converted(1, "password", "new")], scan.Items);
        Assert.Equal(["tokenPort"], scan.Settings);
    }

    /// <summary>Path containment: the key auth is a key item (left in place, as today, so exit 3); tokenPort stays a setting.</summary>
    [Fact]
    public void ASettingWhosePathHoldsAShortStoredValue_StaysASetting()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "contain path", "passphrase: auth\nauth:\n  tokenPort: 8080\n");
        Assert.Equal([Converted(1, "passphrase", "new"), new Row(2, "[key]", "left-in-place", ItemReasons.Key, "run")], scan.Items);
        Assert.Equal(["[key].tokenPort"], scan.Settings);
        Assert.True(scan.Text.Exit == 3 && scan.JsonExit == 3, "exit");
    }

    /// <summary>A longer stored value revives the setting, as today.</summary>
    [Fact]
    public void ASettingHoldingALongerStoredValue_IsRevived()
    {
        using var f = new ScanFixture();
        var alone = Yaml(f, "tokenUrl alone", "tokenUrl: https://auth.example.com/winterwolf\n", "winterwolf");
        Assert.Equal(["tokenUrl"], alone.Settings);
        var scan = Yaml(f, "winterwolf", "password: winterwolf\ntokenUrl: https://auth.example.com/winterwolf\n", "winterwolf");
        Assert.Equal([Converted(1, "password", "new"), Converted(2, "tokenUrl", "new")], scan.Items);
        Assert.Empty(scan.Settings);
    }

    /// <summary>GLM's r5 probe: field-name containment, a longer value revives, a short one doesn't.</summary>
    [Fact]
    public void FieldNameContainment()
    {
        using var f = new ScanFixture();
        Assert.Equal(["tokenWinterwolfUrl"], Yaml(f, "ww alone", "tokenWinterwolfUrl: https://x.example.com/\n").Settings);
        Assert.Equal(["tokenWinterUrl"], Yaml(f, "w alone", "tokenWinterUrl: https://x.example.com/\n").Settings);

        var longer = Yaml(f, "winterwolf field", "password: winterwolf\ntokenWinterwolfUrl: https://x.example.com/\n", "winterwolf");
        Assert.Equal("converted", longer.Items.Single(i => i.Line == 2).Action);
        Assert.Empty(longer.Settings);

        var shorter = Yaml(f, "winter field", "password: winter\ntokenWinterUrl: https://x.example.com/\n", "winter");
        Assert.Equal([Converted(1, "password", "new")], shorter.Items);
        Assert.Single(shorter.Settings);
    }

    /// <summary>
    /// A short vault value contained in a setting doesn't revive it to converted; B5b's elsewhere rule (a setting holding a
    /// value the vault held before the run is listed, left in place) then lists it, as it lists any setting holding a vault
    /// value that isn't revived. A longer vault value revives it, as today.
    /// </summary>
    [Fact]
    public void VaultContainment()
    {
        using var f = new ScanFixture();
        var alone = Yaml(f, "alone", "tokenUrl: https://x.example.com/zqadm\n");
        Assert.Equal(["tokenUrl"], alone.Settings);
        f.Machine.Ok("zqadm", "ingest", "short");
        var sv = Yaml(f, "short vault", "tokenUrl: https://x.example.com/zqadm\n", "zqadm");
        Assert.Equal([Listed(1, "tokenUrl")], sv.Items);
        Assert.Empty(sv.Settings);
        f.Machine.Ok("zqlongvault77", "ingest", "long");
        var longer = Yaml(f, "long vault", "tokenUrl: https://x.example.com/zqlongvault77\n", "zqlongvault77");
        Assert.Empty(longer.Settings);
        Assert.Equal("converted", longer.Items.Single().Action);
    }

    // ------------------------------------------------------------------ still caught

    [Fact]
    public void StillCaught_EachOccurrenceStoredOnItsOwnHit()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "admin admin", "password: admin\npasscode: admin\n", "admin");
        Assert.Equal([Converted(1, "password", "new"), Converted(2, "passcode", "run")], scan.Items);
    }

    [Fact]
    public void StillCaught_ALongerRepeat()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "Winter2025!", "password: Winter2025!\nother: Winter2025!\n", "Winter2025!");
        Assert.Equal([Converted(1, "password", "new"), Converted(2, "other", "run")], scan.Items);
    }

    [Fact]
    public void StillCaught_ARandomRepeat()
    {
        using var f = new ScanFixture();
        const string Random = "Zq8vR2mW7kT4pX9nB3sL6yH1aQ5cE0uJ";
        var scan = Yaml(f, "random", $"password: {Random}\nother: {Random}\n", Random);
        Assert.Equal([Converted(1, "password", "new"), Converted(2, "other", "run")], scan.Items);
    }

    /// <summary>A short value with a shape of its own (a Kubernetes Secret's value) is never held back.</summary>
    [Fact]
    public void StillCaught_AShortValueWithItsOwnShape()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "own shape", "kind: Secret\nstringData:\n  a: \"30\"\n  b: \"30\"\n---\nother: 30\n");
        Assert.Equal([Converted(3, "stringData.a", "new"), Converted(4, "stringData.b", "run"), Listed(6, "other")], scan.Items);
    }

    [Fact]
    public void StillCaught_ALongerVaultValue_Repeated()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("zq-vault-long-77", "ingest", "stored");
        var scan = Yaml(f, "vault long", "other: zq-vault-long-77\nmore: zq-vault-long-77\n", "zq-vault-long-77");
        Assert.Equal([new Row(1, "other", "converted", null, "vault"), new Row(2, "more", "converted", null, "run")], scan.Items);
    }
}

/// <summary>Brief B5g (#557), item 1: the elsewhere sentence and advice the collapsed line ends with.</summary>
internal static class ReportTemplatesText
{
    public static string Elsewhere => TswapCli.ReportTemplates.ReasonSentences[ItemReasons.Elsewhere] + " " + TswapCli.ReportTemplates.MoveOut;
}
