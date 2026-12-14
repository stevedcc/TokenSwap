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

    // ---------------------------------------------------------------- decisions 2, 4 and 7: --convert by ID and all

    internal static List<JsonElement> ItemsAt(JsonElement report, string keyPath) => AttachRunTests.ItemsAt(report, keyPath);

    internal static string ActionAt(JsonElement report, string keyPath) => Assert.Single(ItemsAt(report, keyPath)).GetProperty("action").GetString()!;

    [Theory]
    [InlineData("one")]
    [InlineData("all")]
    [InlineData("comma")]
    [InlineData("spaces")]
    [InlineData("two-arguments")]
    [InlineData("all-twice")]
    public void DryRun_Convert_ShowsWhatWouldBeConverted(string row)
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);
        var ids = DryIds(f);
        var (url, ttl, type) = (ids["token_url"], ids["token_ttl"], ids["token_type"]);
        string[] args = row switch
        {
            "one" => ["--convert", ttl],
            "all" => ["--convert", "all"],
            "comma" => ["--convert", url + "," + ttl],
            "spaces" => ["--convert", " " + url + "  \t" + ttl + " "],
            "two-arguments" => ["--convert", url, "--convert", ttl],
            _ => ["--convert", "all", "--convert", "all"],
        };
        string[] chosen = row switch { "one" => ["token_ttl"], "all" or "all-twice" => ["token_url", "token_ttl", "token_type"], _ => ["token_url", "token_ttl"] };

        var json = f.Run(["--dry-run", "--json", .. args, "a.yaml"]);
        var text = f.Run(["--dry-run", .. args, "a.yaml"]);

        var report = Report(json);
        Assert.True(json.Exit == 0 && text.Exit == 0, row + ": exit");
        foreach (var key in chosen)
            Assert.True(ActionAt(report, key) == "converted", row + ": " + key + " isn't converted");
        var left = Ids(report);
        Assert.True(left.Keys.Order().SequenceEqual(ids.Keys.Except(chosen).Order()), row + ": the other suggestions changed");
        Assert.True(left.All(kv => ids[kv.Key] == kv.Value), row + ": an ID changed");
        Assert.True(report.GetProperty("summary").GetProperty("converted").GetInt32() == 1 + chosen.Length, row + ": converted count");
        foreach (var key in chosen)
            Assert.True(text.Out.Contains($"  {key} -> a-{key} (new): would convert\n", StringComparison.Ordinal), row + ": no would-convert line");
        Assert.True(File.ReadAllText(Path.Combine(f.Root, "a.yaml")) == Chart, row + ": the dry run wrote the file");
        NoValue(json, row);
        NoValue(text, row);
    }

    [Fact]
    public void ConvertAll_WithNoSuggestions_ConvertsNothing()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "client_secret: " + Secret + "\nmode: fast\n");

        var run = f.Run("--dry-run", "--json", "--convert", "all", "a.yaml");

        Assert.True(run.Exit == 0, "exit");
        var report = Report(run);
        Assert.True(report.GetProperty("summary").GetProperty("converted").GetInt32() == 1, "something else was converted");
        Assert.Empty(Ids(report));
        NoValue(run, "all, none");
    }

    /// <summary>The value scalars (and keys) as the reader parses them: value, style, tag and kind, in order.</summary>
    internal static List<(string? Value, ScannedStyle? Style, string? Tag, bool Key)> Parsed(string yaml)
    {
        var read = YamlScalarReader.Read(yaml);
        Assert.True(read.Failure is null, "the text doesn't parse");
        return [.. read.Scalars.Select(s => (s.Value, s.Style, s.Tag, s.IsKey))];
    }

    [Fact]
    public void RealRun_ConvertById_StoresAndMarks_AndTheFillGivesTheSameScalars()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", Chart);
        var ids = DryIds(f);

        var run = f.Run("--json", "--convert", ids["token_url"], "a.yaml");

        Assert.True(run.Exit == 0, "exit");
        var report = Report(run);
        var item = Assert.Single(ItemsAt(report, "token_url"));
        Assert.True(item.GetProperty("action").GetString() == "converted" && item.GetProperty("name").GetString() == "a-token_url", "not stored under its name");
        Assert.Contains("a-token_url", AttachRunTests.Names(f));
        var written = File.ReadAllText(path);
        Assert.True(Regex.IsMatch(written, @"(?m)^token_url: """"  # tswap: a-token_url(:plain)?$"), "no marker on token_url");
        Assert.True(!written.Contains(Url, StringComparison.Ordinal), "the value is still in the file");
        Assert.True(Ids(report).Keys.Order().SequenceEqual(["token_ttl", "token_type"]), "the other suggestions changed");

        var filled = f.Machine.Run("", "apply", path);
        Assert.True(filled.Exit == 0, "the fill");
        Assert.True(Parsed(filled.Out.ReplaceLineEndings("\n")).SequenceEqual(Parsed(Chart)), "the filled file's scalars differ from the original's");
        NoValue(run, "real convert");
    }

    [Fact]
    public void TheSameValueInTwoFiles_ConvertOne_StoresBoth_NoSuggestion_NoElsewhere()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "client_secret: " + Secret + "\ntoken_url: " + Url + "\n");
        f.Write("b.yaml", "token_url: " + Url + "\n");
        var dry = Report(f.Run("--dry-run", "--json", "a.yaml", "b.yaml"));
        var a = dry.GetProperty("possiblySettings").EnumerateArray().Single(s => s.GetProperty("path").GetString() == "a.yaml").GetProperty("id").GetString()!;

        foreach (var real in new[] { false, true })
        {
            var run = f.Run([.. real ? Array.Empty<string>() : ["--dry-run"], "--json", "--convert", a, "a.yaml", "b.yaml"]);
            var report = Report(run);
            var urls = ItemsAt(report, "token_url");
            Assert.True(urls.Count == 2 && urls.All(i => i.GetProperty("action").GetString() == "converted"), $"real {real}: not both converted");
            Assert.True(urls.Select(i => i.GetProperty("name").GetString()).Distinct().Count() == 1, $"real {real}: two names for one value");
            Assert.True(report.GetProperty("possiblySettings").GetArrayLength() == 0, $"real {real}: a suggestion is left");
            Assert.True(ScanFixture.Items(report).All(i => !i.TryGetProperty("reason", out var r) || r.GetString() != "elsewhere"), $"real {real}: an elsewhere item");
            Assert.True(run.Exit == 0, $"real {real}: exit");
            NoValue(run, $"two files, real {real}");
        }
    }

    [Fact]
    public void AWidenedPair_StaysWidened_WhenOneIsConverted()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);
        SuggestionIds.HashForTests = Collide([0xab, 0xcd], "token_url", "token_ttl");
        var dry = DryIds(f);

        var run = f.Run("--dry-run", "--json", "--convert", dry["token_url"], "a.yaml");

        var ids = Ids(Report(run));
        Assert.True(ids["token_ttl"] == dry["token_ttl"] && ids["token_ttl"].Length == 10, "token_ttl's ID changed or narrowed");
        Assert.True(ids["token_type"] == dry["token_type"], "token_type's ID changed");
        NoValue(run, "converted pair");
    }

    // ---------------------------------------------------------------- errors: exit 1, nothing written, nothing typed echoed

    internal const string Typed = "B5D-TYPED-q7w8e9";

    private static Dictionary<string, string> Files(ScanFixture f) =>
        Directory.GetFiles(f.Root).ToDictionary(p => p, p => Convert.ToHexString(File.ReadAllBytes(p)));

    /// <summary>A real run with <paramref name="args"/> that must fail: exit 1, no file or vault change, no typed text.</summary>
    internal static (int Exit, string Out, string Err) Refused(ScanFixture f, string row, params string[] args)
    {
        var files = Files(f);
        var names = AttachRunTests.Names(f);
        var run = f.Run(args);
        Assert.True(run.Exit == 1, row + ": exit");
        Assert.True(run.Out == "", row + ": stdout isn't empty");
        Assert.True(Files(f).OrderBy(kv => kv.Key).SequenceEqual(files.OrderBy(kv => kv.Key)), row + ": a file changed");
        Assert.True(AttachRunTests.Names(f).SequenceEqual(names), row + ": the vault changed");
        NoValue(run, row, Typed);
        return run;
    }

    [Fact]
    public void Errors_ExitOne_NothingWritten_TheTypedTextNowhere()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);
        var ids = DryIds(f);
        var unknown = Enumerable.Range(0, 0x10000).Select(n => $"s-{n:x4}").First(id => !ids.ContainsValue(id));

        var err = Refused(f, "unknown", "--convert", unknown, "a.yaml").Err;
        Assert.True(err.Contains("--convert's value at position 1 is an ID this run doesn't have: run extract --dry-run for the current IDs", StringComparison.Ordinal), "unknown: the message");

        err = Refused(f, "second", "--convert", ids["token_url"], "--convert", Typed, "a.yaml").Err;
        Assert.True(err.Contains("--convert's value at position 2 isn't a suggestion ID", StringComparison.Ordinal), "second: the message");

        err = Refused(f, "piece", "--convert", ids["token_url"] + "," + Typed, "a.yaml").Err;
        Assert.True(err.Contains("--convert's value at position 1 isn't a suggestion ID", StringComparison.Ordinal), "piece: the message");

        err = Refused(f, "upper case", "--convert", ids["token_url"].ToUpperInvariant(), "a.yaml").Err;
        Assert.True(err.Contains("position 1 isn't a suggestion ID", StringComparison.Ordinal), "upper case: the message");

        err = Refused(f, "all mixed", "--convert", "all", "--convert", ids["token_url"], "a.yaml").Err;
        Assert.True(err.Contains(ConvertRequest.AllMixed, StringComparison.Ordinal), "all mixed: the message");

        err = Refused(f, "no value", "a.yaml", "--convert").Err;
        Assert.True(err.Contains("Usage: tswap extract", StringComparison.Ordinal), "no value: the usage");

        // A stale ID: the key renamed after the dry run.
        f.Write("a.yaml", Chart.Replace("token_url:", "token_uri:", StringComparison.Ordinal));
        err = Refused(f, "stale", "--convert", ids["token_ttl"], "--convert", ids["token_url"], "a.yaml").Err;
        Assert.True(err.Contains("--convert's value at position 2 is an ID this run doesn't have: run extract --dry-run", StringComparison.Ordinal), "stale: the message");
    }

    // ---------------------------------------------------------------- decision 5: an attach entry at a converted suggestion

    [UnixTheory(AttachRunTests.Unix)]
    [InlineData(false)]
    [InlineData(true)]
    public void AnAttachEntry_AtAConvertedSuggestion_ConvertOption(bool all)
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", Chart);
        AttachRunTests.Plant(f, Url);
        var ids = DryIds(f);

        var dry = f.Run("--dry-run", "--convert", all ? "all" : ids["token_url"], "a.yaml");
        Assert.True(dry.Out.Contains("  \u00b7 line 2  token_url: the attach rule for this location does nothing (--convert stores this value as a secret in this run)\n",
            StringComparison.Ordinal), "dry: no convert-option note");
        Assert.True(AttachRunTests.WouldAttachLines(dry.Out) == 0, "dry: a would-attach line");

        var run = f.Run("--json", "--convert", all ? "all" : ids["token_url"], "a.yaml");

        var report = Report(run);
        Assert.True(run.Exit == 0, "exit");
        Assert.True(ActionAt(report, "token_url") == "converted", "token_url isn't converted");
        Assert.Contains(("attach-refused", (string?)"convert-option"), AttachRunTests.Notes(report));
        Assert.True(AttachRunTests.Notes(report).Count(n => n.Code == "attach-refused") == 1, "another attach note");
        Assert.Null(AttachRunTests.Field(f, "a-client_secret", "token_url"));
        Assert.Contains("a-token_url", AttachRunTests.Names(f));
        Assert.True(!File.ReadAllText(path).Contains(Url, StringComparison.Ordinal), "the value is still in the file");
        NoValue(dry, "convert-option dry");
        NoValue(run, "convert-option");
    }
}
