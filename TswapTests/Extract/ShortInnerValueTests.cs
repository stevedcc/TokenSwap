using System.Text.Json;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B6d (#580), item 1, the owner's decision of 2026-12-23: an embedded block's inner value that is short
/// (<c>ShortValues.IsShortOrNumeric</c> once unwrapped: fewer than 8 characters, or all digits) is still redacted wherever
/// it appears, except that it does not hide an ordinary key name (<c>OutputRedaction.IsOrdinaryKey</c>). Its texts are
/// plain members; a long inner value's copies stay secret, whatever their own length. Through the command, each row's key
/// path and name in --json, with no long secret of the fixture in any output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ShortInnerValueTests
{
    private const string V = "Zq9-short-inner-pw-77";
    private const string V2 = "Zq9-short-inner-two-77";
    private const string V3 = "Zq9-short-inner-three-77";
    private const string Url = "https://auth.zqsetting.example";
    private static readonly string Ghp = DetectionTests.Ghp;

    /// <summary>The report's shape: a stored block (left in place, <c>block</c>) holding <c>wsrep_sst_auth="root:"</c>.</summary>
    private const string Mariadb = "mariadbConfiguration: |-\n  [mysqld]\n  wsrep_sst_auth=\"root:\"\n  bind-address=0.0.0.0\n";

    /// <summary>A flagged (suspicious) INI block whose one counted value is <paramref name="value"/>.</summary>
    private static string Flagged(string value) => $"configuration: |\n  [db]\n  user = app\n  password = {value}\n";

    /// <summary>Every long secret a fixture holds: none may appear in any output.</summary>
    private static readonly string[] Values = [V, V2, V3, Ghp, Url];

    private sealed record Scan((int Exit, string Out, string Err) Text, JsonElement Report);

    private static Scan DryRun(ScanFixture f, string yaml, string row)
    {
        f.Write("values.yaml", yaml);
        var text = f.Run("--dry-run", "values.yaml");
        var json = f.Run("--dry-run", "--json", "values.yaml");
        ExtractVaultTests.NoValue(text, row + " (text)", Values);
        ExtractVaultTests.NoValue(json, row + " (json)", Values);
        return new Scan(text, JsonDocument.Parse(json.Out).RootElement.Clone());
    }

    private static string? S(JsonElement e, string name) => e.TryGetProperty(name, out var p) && p.ValueKind is JsonValueKind.String ? p.GetString() : null;

    private static JsonElement ItemAt(Scan scan, int line, string row) =>
        ScanFixture.Items(scan.Report).SingleOrDefault(i => i.GetProperty("line").GetInt32() == line) is { ValueKind: JsonValueKind.Object } item
            ? item
            : throw new Xunit.Sdk.XunitException($"{row}: no item at line {line}: {scan.Report}");

    private static void Printed(Scan scan, int line, string keyPath, string nameEnd, string row)
    {
        var item = ItemAt(scan, line, row);
        Assert.True(S(item, "keyPath") == keyPath, $"{row}: key path {S(item, "keyPath")}, expected {keyPath}");
        Assert.True(S(item, "name") is { } name && name.EndsWith(nameEnd, StringComparison.Ordinal), $"{row}: name {S(item, "name")}, expected …{nameEnd}");
    }

    private static void Hidden(Scan scan, int line, string keyPath, string word, string row)
    {
        var item = ItemAt(scan, line, row);
        Assert.True(S(item, "keyPath") == keyPath, $"{row}: key path {S(item, "keyPath")}, expected {keyPath}");
        Assert.True(S(item, "name") is { } name && !name.Contains(word, StringComparison.OrdinalIgnoreCase), $"{row}: name {S(item, "name")} holds {word}");
    }

    /// <summary>Row a: the report's shape. <c>rootUser.password</c> prints, in text and under -v (text and --json).</summary>
    [Fact]
    public void RowA_TheReportsShape_PrintsTheOrdinaryKey()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Mariadb + $"rootUser:\n  password: {V}\n", "a");
        var block = ItemAt(scan, 1, "a");
        Assert.True(S(block, "action") == "left-in-place" && S(block, "reason") == "block", "a: the block is stored, left in place");
        Printed(scan, 6, "rootUser.password", "-rootuser-password", "a");
        Assert.Contains("rootUser.password", scan.Text.Out, StringComparison.Ordinal);
        Assert.Contains("-rootuser-password", scan.Text.Out, StringComparison.Ordinal);

        f.Machine.Verbose = true;
        var verbose = DryRun(f, Mariadb + $"rootUser:\n  password: {V}\n", "a, -v");
        Assert.True(ItemAt(verbose, 6, "a, -v").TryGetProperty("why", out _), "a, -v: the item carries its explanation");
        Printed(verbose, 6, "rootUser.password", "-rootuser-password", "a, -v");
        Assert.Contains("rootUser.password", verbose.Text.Out, StringComparison.Ordinal);
        Assert.Contains("-rootuser-password", verbose.Text.Out, StringComparison.Ordinal);
    }

    /// <summary>Row b: the same beside a flagged block holding <c>password = root</c>.</summary>
    [Fact]
    public void RowB_AFlaggedBlock_PrintsTheOrdinaryKey()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Flagged("root") + $"rootUser:\n  password: {V}\n", "b");
        Assert.True(S(ItemAt(scan, 1, "b"), "reason") == "embedded", "b: the block is flagged");
        Printed(scan, 6, "rootUser.password", "-rootuser-password", "b");
        Assert.Contains("rootUser.password", scan.Text.Out, StringComparison.Ordinal);
    }

    /// <summary>Row c: a key that is not ordinary still hides the short value.</summary>
    [Fact]
    public void RowC_AKeyThatIsNotOrdinary_IsStillRedacted()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Mariadb + $"root9:\n  password: {V}\nmy_root_1:\n  password: {V2}\n", "c");
        Hidden(scan, 6, "[key].password", "root", "c, root9");
        Hidden(scan, 8, "[key].password", "root", "c, my_root_1");
    }

    /// <summary>Row d: 7 letters is short.</summary>
    [Fact]
    public void RowD_SevenLetters_IsShort()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Flagged("hunterx") + $"hunterxUser:\n  password: {V}\n", "d");
        Printed(scan, 6, "hunterxUser.password", "-hunterxuser-password", "d");
    }

    /// <summary>Row e: 8 letters is long, as before B6d.</summary>
    [Fact]
    public void RowE_EightLetters_IsLong()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Flagged("hunterxy") + $"hunterxyUser:\n  password: {V}\n", "e");
        Hidden(scan, 6, "[key].password", "hunterxy", "e");
    }

    /// <summary>Row f: the short text is also an item's value elsewhere in the run: secret wins.</summary>
    [Fact]
    public void RowF_AlsoAnItemsValue_SecretWins()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Mariadb + $"other:\n  password: root\nrootUser:\n  password: {V}\n", "f");
        var other = ItemAt(scan, 6, "f");
        Assert.True(S(other, "keyPath") == "other.password" && S(other, "action") == "converted", $"f: other.password is stored: {other}");
        Hidden(scan, 8, "[key].password", "root", "f");
    }

    /// <summary>Row g: under 4 characters, as <c>EmbeddedConfigTests.AShortInnerValue_IsRedactedInKeyPathsAndNames</c> has it.</summary>
    [Fact]
    public void RowG_UnderFourCharacters_InANonOrdinaryKey_IsRedacted()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Flagged("Q7z") + $"other:\n  my_Q7z_token: {V}\n", "g");
        Hidden(scan, 6, "other.[key]", "q7z", "g");
    }

    /// <summary>Row h: the real run of row a stores the secret under its ordinary name, and <c>names</c> lists it.</summary>
    [Fact]
    public void RowH_TheRealRun_NamesTheSecretForTheKey()
    {
        using var f = new ScanFixture();
        f.Write("values.yaml", Mariadb + $"rootUser:\n  password: {V}\n");
        var real = f.Run("--json", "values.yaml");
        ExtractVaultTests.NoValue(real, "h, real run", Values);
        var item = ScanFixture.Items(JsonDocument.Parse(real.Out).RootElement).Single(i => i.GetProperty("line").GetInt32() == 6);
        Assert.True(S(item, "keyPath") == "rootUser.password", $"h: key path {S(item, "keyPath")}");
        Assert.True(S(item, "name") is { } name && name.EndsWith("-rootuser-password", StringComparison.Ordinal), $"h: name {S(item, "name")}");
        Assert.Contains(AttachRunTests.Names(f), n => n.EndsWith("-rootuser-password", StringComparison.Ordinal));
    }

    /// <summary>Row i: a quoted value counts twice (with and without its quotes): both follow the unwrapped value.</summary>
    [Theory]
    [InlineData("wsrep_sst_auth=\"rooter:\"", "rooterUser")]
    [InlineData("wsrep_sst_auth='rooter:'", "rooterUser")]
    [InlineData("password = \"hunterx\"", "hunterxUser")]
    public void RowI_QuotedTwins_FollowTheUnwrappedValue(string line, string key)
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, $"configuration: |\n  [db]\n  user = app\n  {line}\n{key}:\n  password: {V}\n", "i " + line);
        Printed(scan, 6, key + ".password", "-" + key.ToLowerInvariant() + "-password", "i " + line);
    }

    /// <summary>Row j: a block-style inner value keeps its line break; it follows the unwrapped value.</summary>
    [Fact]
    public void RowJ_ABlockStyleInnerValue_FollowsTheUnwrappedValue()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, $"configuration: |\n  spring:\n    password: |\n      hunterx\nhunterxUser:\n  password: {V}\n", "j");
        Assert.True(S(ItemAt(scan, 1, "j"), "reason") == "embedded", "j: the block is flagged");
        Printed(scan, 6, "hunterxUser.password", "-hunterxuser-password", "j");
    }

    /// <summary>Row k: a long inner value's short decoded copy is still secret.</summary>
    [Fact]
    public void RowK_ALongValuesShortCopy_IsSecret()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Flagged("%68%75%6E%74%65%72") + $"hunterUser:\n  password: {V}\n", "k");
        Hidden(scan, 6, "[key].password", "hunter", "k");
    }

    /// <summary>Row l: a suggestion under <c>rootUser</c> prints its key path; the rule is still withheld with the no-rule note.</summary>
    [Fact]
    public void RowL_ASuggestionUnderTheKey_PrintsItsKeyPath_RuleWithheld()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Mariadb + $"rootUser:\n  password: {V}\n  token_url: {Url}\n", "l");
        var setting = Assert.Single(scan.Report.GetProperty("possiblySettings").EnumerateArray());
        Assert.True(S(setting, "keyPath") == "rootUser.token_url", $"l: key path {S(setting, "keyPath")}");
        Assert.Equal(JsonValueKind.Null, setting.GetProperty("rule").ValueKind);
        Assert.Equal("(no rule can be printed for this location)", S(setting, "ruleNote"));
        Assert.Contains("rootUser.token_url", scan.Text.Out, StringComparison.Ordinal);
        Assert.Contains("(no rule can be printed for this location)", scan.Text.Out, StringComparison.Ordinal);
    }

    /// <summary>Row m: a pair whose name is an ordinary key holding the short value is named for it.</summary>
    [Fact]
    public void RowM_AnOrdinaryPairName_NamesThePair()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Flagged("hunterx") + $"env:\n  - name: DB_HUNTERX_PASSWORD\n    value: {V}\n", "m");
        var item = ItemAt(scan, 7, "m");
        Assert.True(S(item, "keyPath") == "env[0].value", $"m: key path {S(item, "keyPath")}");
        Assert.True(S(item, "name") is { } name && name.EndsWith("-env-db_hunterx_password", StringComparison.Ordinal), $"m: name {S(item, "name")}");
    }

    /// <summary>Row n: a pair name that is not an ordinary key and holds the short value is refused (the positional name).</summary>
    [Theory]
    [InlineData("n, DB_HUNTERX_1", "DB_HUNTERX_1", "hunterx")]
    [InlineData("n, root9", "root9", "root")]
    public void RowN_ANonOrdinaryPairName_IsRefused(string row, string pairName, string word)
    {
        using var f = new ScanFixture();
        var block = word == "root" ? Mariadb : Flagged("hunterx");
        var yaml = block + $"env:\n  - name: {pairName}\n    value: {Ghp}\n";
        var scan = DryRun(f, yaml, row);
        var item = ItemAt(scan, 7, row);
        Assert.True(S(item, "keyPath") == "env[0].value", $"{row}: key path {S(item, "keyPath")}");
        Assert.True(S(item, "name") is { } name && name.EndsWith("-0-value", StringComparison.Ordinal), $"{row}: name {S(item, "name")}");
        Assert.All(ScanFixture.Items(scan.Report), i => Assert.False(S(i, "name") is { } n && n.Contains(word, StringComparison.OrdinalIgnoreCase), $"{row}: a name holds {word}"));
        var real = f.Run("values.yaml");
        ExtractVaultTests.NoValue(real, row + ", real run", Values);
        Assert.All(AttachRunTests.Names(f), n => Assert.False(n.Contains(word, StringComparison.OrdinalIgnoreCase), $"{row}: stored name {n}"));
    }

    /// <summary>Row o: ordinary keys with separators print.</summary>
    [Theory]
    [InlineData("root_user", "root_user.password", "-root_user-password")]
    [InlineData("root-user", "root-user.password", "-root-user-password")]
    [InlineData("root.user", @"root\.user.password", "-root-user-password")]
    public void RowO_OrdinaryKeysWithSeparators_Print(string key, string keyPath, string nameEnd)
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Mariadb + $"{key}:\n  password: {V}\n", "o " + key);
        Printed(scan, 6, keyPath, nameEnd, "o " + key);
    }

    /// <summary>
    /// The final review's row: a long inner value's copy shorter than 4 characters keeps the short list's route
    /// (ExtractScan.Collect's <c>shortS</c>): secret, without its encoded forms. <c>%61%62%63</c> decodes to <c>abc</c>: a
    /// non-ordinary key holding <c>abc</c> is <c>[key]</c>; one holding its base64 form <c>YWJj</c> prints as itself; and,
    /// since the copy is secret, not plain, an ordinary key holding it (<c>abcUser</c>) is <c>[key]</c> too.
    /// </summary>
    [Fact]
    public void ALongValuesCopyUnderFourCharacters_IsSecret_WithoutItsEncodedForms()
    {
        using var f = new ScanFixture();
        var yaml = $"configuration: |\n  [db]\n  user = app\n  password = %61%62%63\nother:\n  x1abc_password: {V}\n  x1YWJj_password: {V2}\nabcUser:\n  password: {V3}\n";
        var scan = DryRun(f, yaml, "short copy");
        Hidden(scan, 6, "other.[key]", "abc", "short copy, x1abc");
        Printed(scan, 7, "other.x1YWJj_password", "-other-x1ywjj_password", "short copy, x1YWJj");
        // Secret, not plain: an ordinary key holding the copy is hidden too.
        Hidden(scan, 9, "[key].password", "abc", "short copy, abcUser");
    }

    /// <summary>Row q: a text that is a copy of a long inner value is secret, whatever its other parents.</summary>
    [Fact]
    public void RowQ_TwoParents_TheLongOneWins()
    {
        using var f = new ScanFixture();
        var yaml = $"configuration: |\n  [db]\n  password = hunterx\n  token = %68%75%6E%74%65%72%78\nhunterxUser:\n  password: {V}\n";
        var scan = DryRun(f, yaml, "q");
        Hidden(scan, 6, "[key].password", "hunterx", "q");
    }

    /// <summary>Row p: a key of 41 letters is not an ordinary key.</summary>
    [Fact]
    public void RowP_FortyOneLetters_IsNotOrdinary()
    {
        const string key = "rootUserAbcdefghijklmnopqrstuvwxyzAbcdefg";
        Assert.Equal(41, key.Length);
        using var f = new ScanFixture();
        var scan = DryRun(f, Mariadb + $"{key}:\n  password: {V}\n", "p");
        Hidden(scan, 6, "[key].password", "root", "p");
    }
}
