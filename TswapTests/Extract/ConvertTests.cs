using System.Text.Json;
using System.Text.RegularExpressions;
using TswapCli.Commands;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5d (#557, #171): suggestions' IDs, and <c>--convert</c> storing chosen suggestions (or values named by a full
/// location) as secrets. Every value is a marker; no assertion compares output text with <c>Assert.Equal</c>, and every
/// command-level row checks that no secret and no typed text is in stdout, stderr or <c>--json</c>.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ConvertTests : IDisposable
{
    public void Dispose()
    {
        SuggestionIds.HashForTests = null;
        ExtractCommand.ResultObserverForTests = null;
    }

    internal const string Secret = "B5D-MARK-1-secret-zq";
    internal const string Url = "https://idp.example.com/oauth2/token";

    /// <summary>One secret and three settings.</summary>
    internal const string Chart = "client_secret: " + Secret + "\ntoken_url: " + Url + "\ntoken_ttl: 300\ntoken_type: bearer\n";

    internal static void NoValue((int Exit, string Out, string Err) run, string row, params string[] values) =>
        ExtractVaultTests.NoValue(run, row, [Secret, Url, .. values]);

    internal static JsonElement Report((int Exit, string Out, string Err) run) => JsonDocument.Parse(run.Out).RootElement.Clone();

    /// <summary>Each suggestion's ID by its key path; each <c>convert</c> checked to be <c>--convert</c> and the ID.</summary>
    internal static Dictionary<string, string> Ids(JsonElement report)
    {
        var ids = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var s in report.GetProperty("possiblySettings").EnumerateArray())
        {
            var id = s.GetProperty("id").GetString()!;
            Assert.True(s.GetProperty("convert").GetString() == "--convert " + id, "convert isn't the option for its ID");
            ids[s.GetProperty("keyPath").GetString()!] = id;
        }
        return ids;
    }

    /// <summary>The IDs a text report prints, each on its convert line.</summary>
    internal static List<string> TextIds(string stdout) =>
        [.. Regex.Matches(stdout, @"(?m)^    (s-[0-9a-f]+): to store it as a secret, run extract with --convert (s-[0-9a-f]+)$")
            .Select(m => { Assert.True(m.Groups[1].Value == m.Groups[2].Value, "a convert line names two IDs"); return m.Groups[1].Value; })];

    private static Dictionary<string, string> DryIds(ScanFixture f, string file = "a.yaml") => Ids(Report(f.Run("--dry-run", "--json", file)));

    // ---------------------------------------------------------------- decision 1: the IDs

    [Fact]
    public void DryAndRealRun_PrintTheSameIds_InTextAndJson()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);

        var dryJson = f.Run("--dry-run", "--json", "a.yaml");
        var dryText = f.Run("--dry-run", "a.yaml");
        var ids = Ids(Report(dryJson));
        Assert.True(ids.Count == 3, "not three suggestions");
        Assert.True(ids.Values.All(id => Regex.IsMatch(id, @"\As-[0-9a-f]{4}\z")), "an ID isn't s- and 4 hex");
        Assert.True(ids.Values.Distinct().Count() == 3, "two IDs are equal");
        Assert.True(TextIds(dryText.Out).SequenceEqual(ids.Values), "the text's IDs differ from --json's");

        var real = f.Run("--json", "a.yaml");
        Assert.True(real.Exit == 0, "real run exit");
        var realIds = Ids(Report(real));
        Assert.True(realIds.Count == 3 && realIds.All(kv => ids[kv.Key] == kv.Value), "the real run's IDs differ");
        var realText = f.Run("a.yaml");
        Assert.True(TextIds(realText.Out).SequenceEqual(ids.Values), "a second real run's text IDs differ");
        foreach (var run in new[] { dryJson, dryText, real, realText })
            NoValue(run, "ids");
    }

    [Fact]
    public void RenamingAKey_ChangesItsId_ACommentAboveOrANewValueDoesNot()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);
        var before = DryIds(f);

        f.Write("a.yaml", "client_secret: " + Secret + "\n# a comment\n\ntoken_url: https://idp.example.com/a/much/longer/oauth2/token/path\n" +
            "token_ttl: 3600\ntoken_type: basic\n");
        var after = DryIds(f);
        Assert.True(after.Count == 3 && after.All(kv => before[kv.Key] == kv.Value), "a comment, a blank line or a new value changed an ID");

        f.Write("a.yaml", Chart.Replace("token_ttl:", "token_lifetime:", StringComparison.Ordinal));
        var renamed = DryIds(f);
        Assert.True(renamed["token_url"] == before["token_url"] && renamed["token_type"] == before["token_type"], "another ID changed");
        Assert.True(!renamed.ContainsKey("token_ttl") && !renamed.ContainsValue(before["token_ttl"]), "the renamed key kept its ID");
    }

    /// <summary>A seam hash: <paramref name="prefix"/> over the real hash's first bytes for the named key paths.</summary>
    internal static Func<string, byte[], byte[]> Collide(byte[] prefix, params string[] keyPaths) => (canonical, hash) =>
    {
        if (!keyPaths.Contains(canonical))
            return hash;
        var copy = (byte[])hash.Clone();
        prefix.CopyTo(copy, 0);
        return copy;
    };

    [Fact]
    public void AForcedCollision_WidensBothTo8_TheThirdKeeps4()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);
        SuggestionIds.HashForTests = Collide([0xab, 0xcd], "token_url", "token_ttl");

        var ids = DryIds(f);

        Assert.True(Regex.IsMatch(ids["token_url"], @"\As-abcd[0-9a-f]{4}\z"), "token_url isn't 8 hex");
        Assert.True(Regex.IsMatch(ids["token_ttl"], @"\As-abcd[0-9a-f]{4}\z"), "token_ttl isn't 8 hex");
        Assert.True(Regex.IsMatch(ids["token_type"], @"\As-[0-9a-f]{4}\z"), "token_type isn't 4 hex");
    }

    [Fact]
    public void AForced8Collision_WidensTo16()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);
        SuggestionIds.HashForTests = Collide([0xab, 0xcd, 0xef, 0x01], "token_url", "token_ttl");

        var ids = DryIds(f);

        Assert.True(Regex.IsMatch(ids["token_url"], @"\As-abcdef01[0-9a-f]{8}\z"), "token_url isn't 16 hex");
        Assert.True(Regex.IsMatch(ids["token_ttl"], @"\As-abcdef01[0-9a-f]{8}\z"), "token_ttl isn't 16 hex");
        Assert.True(Regex.IsMatch(ids["token_type"], @"\As-[0-9a-f]{4}\z"), "token_type isn't 4 hex");
    }

    [UnixFact(AttachRunTests.Unix)]
    public void AWidenedPair_StaysWidened_WhenOneIsAttached()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);
        SuggestionIds.HashForTests = Collide([0xab, 0xcd], "token_url", "token_ttl");
        var dry = DryIds(f);
        AttachRunTests.Plant(f, Url);

        var real = f.Run("--json", "a.yaml");

        var ids = Ids(Report(real));
        Assert.True(!ids.ContainsKey("token_url"), "the attached setting is still a suggestion");
        Assert.True(ids["token_ttl"] == dry["token_ttl"] && ids["token_ttl"].Length == 10, "token_ttl's ID changed or narrowed");
        Assert.True(ids["token_type"] == dry["token_type"], "token_type's ID changed");
        Assert.True(ScanFixture.Items(Report(real)).Any(i => i.GetProperty("action").GetString() == "attached"), "token_url isn't attached");
        NoValue(real, "attached pair");
    }
}
