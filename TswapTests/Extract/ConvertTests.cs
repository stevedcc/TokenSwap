using System.Text.Json;
using System.Text.RegularExpressions;
using SecretLocator;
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

        // Round 1 (GLM M1): the position of the first value that isn't all.
        const string Mixed = " names an ID or a full location beside all: all already means every suggestion";
        err = Refused(f, "all mixed", "--convert", "all", "--convert", "all", "--convert", ids["token_url"], "a.yaml").Err;
        Assert.True(err.Contains("--convert's value at position 3" + Mixed, StringComparison.Ordinal), "all mixed: the message");
        err = Refused(f, "all mixed, one value", "--convert", ids["token_url"] + ",all", "--convert", ids["token_ttl"], "a.yaml").Err;
        Assert.True(err.Contains("--convert's value at position 1" + Mixed, StringComparison.Ordinal), "all mixed, one value: the message");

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

    // ---------------------------------------------------------------- decision 3: full locations

    private static string Loc(ScanFixture f, string file, string keyPart) => f.Root + "/" + file + "#" + keyPart;

    [UnixTheory("full locations are POSIX paths")]
    [InlineData("silent", "mode: zqsilent01\n", "zqsilent01", 0)]
    [InlineData("suspicious", "blob: aB3dE6gH9jK2mN5pQ8rStU7vWxYz12\n", "aB3dE6gH9jK2mN5pQ8rStU7vWxYz12", 2)]
    public void AFullLocation_ConvertsASilentOrSuspiciousValue(string row, string line, string value, int exitBefore)
    {
        using var f = new ScanFixture();
        var key = line[..line.IndexOf(':')];
        var path = f.Write("a.yaml", "client_secret: " + Secret + "\n" + line);
        var before = f.Run("--dry-run", "--json", "a.yaml");
        Assert.True(before.Exit == exitBefore, row + ": exit without --convert");

        var dry = f.Run("--dry-run", "--json", "--convert", Loc(f, "a.yaml", key + "@1"), "a.yaml");
        Assert.True(dry.Exit == 0, row + ": dry exit");
        Assert.True(ActionAt(Report(dry), key) == "converted", row + ": not converted");

        var run = f.Run("--convert", Loc(f, "a.yaml", key + "@1"), "a.yaml");
        Assert.True(run.Exit == 0, row + ": exit");
        Assert.Contains("a-" + key, AttachRunTests.Names(f));
        Assert.True(!File.ReadAllText(path).Contains(value, StringComparison.Ordinal), row + ": the value is still in the file");
        foreach (var r in new[] { before, dry, run })
            NoValue(r, row, value);
    }

    /// <summary>
    /// Round 1 (GLM I1, the owner's ruling): an explicit --convert wins over a key exclusion. A value the run stores but
    /// leaves in place for its shape under an excluded key is converted where its position takes a marker; where it can't,
    /// it keeps today's outcome.
    /// </summary>
    [UnixFact("full locations are POSIX paths; the operator's rules are applied on Unix only")]
    public void AnExcludedShape_ConvertedByFullLocation_IsMarked_AndTheFillGivesTheSameScalars()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile("{\"exclude_keys\": [\"password\"]}");
        var text = "client_secret: " + Secret + "\npassword: " + Samples.Ghp + "\n";
        var path = f.Write("a.yaml", text);
        var before = f.Run("--dry-run", "--json", "a.yaml");
        Assert.True(before.Exit == 3 && ActionAt(Report(before), "password") == "left-in-place", "without --convert: not excluded-shape");

        var dry = f.Run("--dry-run", "--json", "--convert", Loc(f, "a.yaml", "password@1"), "a.yaml");
        Assert.True(dry.Exit == 0, "dry exit");
        Assert.True(ActionAt(Report(dry), "password") == "converted", "dry: not converted");
        Assert.True(File.ReadAllText(path) == text, "the dry run wrote");

        var run = f.Run("--json", "--convert", Loc(f, "a.yaml", "password@1"), "a.yaml");
        Assert.True(run.Exit == 0, "exit");
        Assert.True(ActionAt(Report(run), "password") == "converted", "not converted");
        Assert.Contains("a-password", AttachRunTests.Names(f));
        var written = File.ReadAllText(path);
        Assert.True(Regex.IsMatch(written, @"(?m)^password: """"  # tswap: a-password(:plain)?$"), "no marker on password");
        Assert.True(!written.Contains(Samples.Ghp, StringComparison.Ordinal), "the value is still in the file");

        var filled = f.Machine.Run("", "apply", path);
        Assert.True(filled.Exit == 0, "the fill");
        Assert.True(Parsed(filled.Out.ReplaceLineEndings("\n")).SequenceEqual(Parsed(text)), "the filled file's scalars differ from the original's");
        foreach (var r in new[] { before, dry, run })
            NoValue(r, "excluded-shape", Samples.Ghp);
    }

    [UnixFact("full locations are POSIX paths; the operator's rules are applied on Unix only")]
    public void AnExcludedShape_WhereNoMarkerFits_KeepsTodaysOutcome()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile("{\"exclude_keys\": [\"password\"]}");
        var text = "client_secret: " + Secret + "\nlogin: {password: " + Samples.Ghp + "}\n";
        var path = f.Write("a.yaml", text);
        var before = f.Run("--dry-run", "--json", "a.yaml");

        var run = f.Run("--json", "--convert", Loc(f, "a.yaml", "login.password@1"), "a.yaml");

        Assert.True(run.Exit == before.Exit && run.Exit == 3, "exit");
        var item = Assert.Single(ItemsAt(Report(run), "login.password"));
        var was = Assert.Single(ItemsAt(Report(before), "login.password"));
        Assert.True(item.GetProperty("action").GetString() == "left-in-place"
            && item.GetProperty("reason").GetString() == was.GetProperty("reason").GetString(), "not today's outcome");
        Assert.Contains(Samples.Ghp, File.ReadAllText(path), StringComparison.Ordinal);
        NoValue(before, "flow before", Samples.Ghp);
        NoValue(run, "flow", Samples.Ghp);
    }

    [UnixFact("full locations are POSIX paths")]
    public void AFullLocation_WithACommaAndASpaceInItsPath_IsOneValue()
    {
        using var f = new ScanFixture();
        var path = f.Write("my dir,x/c.yaml", "client_secret: " + Secret + "\nmode: zqsilent02\n");

        var run = f.Run("--json", "--convert", Loc(f, "my dir,x/c.yaml", "mode@1"), "my dir,x/c.yaml");

        Assert.True(run.Exit == 0, "exit");
        Assert.True(ActionAt(Report(run), "mode") == "converted", "not converted");
        Assert.True(!File.ReadAllText(path).Contains("zqsilent02", StringComparison.Ordinal), "the value is still in the file");
        NoValue(run, "comma path", "zqsilent02");
    }

    [UnixFact("full locations are POSIX paths")]
    public void AFullLocation_NamesTheSecondOfTwoByItsOrdinal()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "client_secret: " + Secret + "\nmode: zqdup0001\nmode: zqdup0002\n");

        var run = f.Run("--dry-run", "--json", "--convert", Loc(f, "a.yaml", "mode@1~2"), "a.yaml");

        var item = Assert.Single(ItemsAt(Report(run), "mode"));
        Assert.True(item.GetProperty("line").GetInt32() == 3 && item.GetProperty("action").GetString() == "converted", "not the second one converted");
        Assert.True(item.GetProperty("duplicate").GetInt32() == 2, "duplicate");
        NoValue(run, "ordinal", "zqdup0001", "zqdup0002");
    }

    /// <summary>Each refused full location: its file, text, the location's key part (or a whole value), and the message's start.</summary>
    public static TheoryData<string, string, string, string, string> RefusedRows() => new()
    {
        { "json true", "a.json", "{\"client_secret\": \"S1-zq-json\", \"enabled\": true}", "enabled@1", "names a value extract never stores" },
        { "json empty", "a.json", "{\"client_secret\": \"S1-zq-json\", \"note\": \"\"}", "note@1", "names a value extract never stores" },
        { "yaml true", "a.yaml", "flag: true\n", "flag@1", "names a value extract never stores" },
        { "yaml null", "a.yaml", "flag: null\n", "flag@1", "names a value extract never stores" },
        { "dollar brace", "a.yaml", "x: ${VAR}\n", "x@1", "names a value extract never stores" },
        { "template", "a.yaml", "x: \"{{ .Values.x }}\"\n", "x@1", "names a value extract never stores" },
        // Round 3 (GLM, the owner's placeholder rule of 2026-12-15): a placeholder the run doesn't store is refused the same way.
        { "placeholder -", "a.yaml", "client_secret: S1-zq-ph\npassword: \"-\"\n", "password@1", "names a value extract never stores" },
        { "placeholder ***", "a.yaml", "password: \"***\"\n", "password@1", "names a value extract never stores" },
        { "placeholder word", "a.yaml", "password: changeme\n", "password@1", "names a value extract never stores" },
        { "env by index", "c.yaml", EnvChart, "services.app.environment[1]@1", "names a Compose list entry: a full location can't name one; convert it by its ID instead: --convert s-" },
        { "env by name", "c.yaml", EnvChart, "services.app.environment.TOKEN_URL@1", "names a Compose list entry: a full location can't name one; convert it by its ID instead: --convert s-" },
        { "env, no ID", "c.yaml", EnvChart, "services.app.environment[2]@1", "names a Compose list entry, and a full location can't name one; it isn't a suggestion" },
        // Round 1 (GLM M2): an entry this run stores itself (DB_PASSWORD) is refused, saying so.
        { "env, stored, by index", "c.yaml", EnvChart, "services.app.environment[0]@1", "names a Compose list entry this run already stores as a secret: drop this --convert value" },
        { "env, stored, by name", "c.yaml", EnvChart, "services.app.environment.DB_PASSWORD@1", "names a Compose list entry this run already stores as a secret: drop this --convert value" },
        { "nothing", "a.yaml", "mode: fast\n", "nosuch@1", "names no value extract read" },
        { "typed key", "a.yaml", "mode: fast\n", Typed + "@1", "names no value extract read" },
        { "a file not read", "a.yaml", "mode: fast\n", "/" + Typed + "/a.yaml#mode@1", "names no value extract read" },
        { "a JSON marker", "a.json", "{\"token\": \"# tswap: s1:json\"}", "token@1", "names a value that already has a tswap marker" },
        { "a marker", "a.yaml", "token: \"\"  # tswap: s1\n", "token@1", "names a value that already has a tswap marker, and a value takes only one: if that marker is wrong, take it out" },
        { "relative", "a.yaml", "mode: fast\n", Typed + "/a.yaml#mode@1", "isn't a suggestion ID (s- and lower-case hex), 'all', or a full location given as its own --convert value" },
        { "no hash", "a.yaml", "mode: fast\n", "/" + Typed + "/a.yaml", "isn't a well-formed full location: it has a location without '#'" },
        { "a marker, CR only", "a.yaml", "a: 1\rmode: zqcr01  # tswap: s1\rb: 2\r", "mode@1", "names a value that already has a tswap marker" },
        { "undecodable", "a.json", "{\"note\": \"\\ud800\"}", "note@1", "names a value extract can't store" },
    };

    internal const string EnvChart = "services:\n  app:\n    environment:\n      - DB_PASSWORD=B5D-MARK-env-01\n      - TOKEN_URL=" + Url + "\n" +
        "      - MODE=batch\n";

    [UnixTheory("full locations are POSIX paths")]
    [MemberData(nameof(RefusedRows))]
    public void AFullLocation_Refused(string row, string file, string text, string keyPart, string message)
    {
        using var f = new ScanFixture();
        f.Write(file, text);
        var location = keyPart.Contains('#') || !keyPart.Contains('@') ? keyPart : Loc(f, file, keyPart);

        var err = Refused(f, row, "--convert", location, file).Err;

        Assert.True(err.Contains("--convert's value at position 1 " + message, StringComparison.Ordinal), row + ": the message");
        NoValue((1, "", err), row, "S1-zq-json", "S1-zq-ph", "B5D-MARK-env-01");
    }

    /// <summary>A marker on a later line isn't the value's, whatever YAML line break lies between.</summary>
    [Theory]
    [InlineData("\n")]
    [InlineData("\r")]
    [InlineData("\u0085")]
    [InlineData("\u2028")]
    [InlineData("\u2029")]
    public void AMarkerOnTheNextLine_IsNotTheValues(string lineBreak)
    {
        var text = "mode: v" + lineBreak + "# tswap: s1\nb: w  # tswap: s2" + lineBreak;
        var read = YamlScalarReader.Read(text);
        var entry = new InputEntry("/x/a.yaml", "a.yaml", null, null, false, null, null, null, InputFormat.Yaml, read, text);

        Assert.False(SettingShapes.HoldsMarker(entry, read.Scalars.Single(s => s.Value == "v")));
        Assert.True(SettingShapes.HoldsMarker(entry, read.Scalars.Single(s => s.Value == "w")));
    }

    /// <summary>
    /// Brief B5f (#557), item E: a whole template action the run doesn't store is refused with the "never stores" error,
    /// whose template clause says why: storing it would break the template when the file is filled.
    /// </summary>
    [UnixFact("full locations are POSIX paths")]
    public void AWholeTemplateAction_IsRefused_NeverStores()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "client_secret: S1-zq-tpl\npassword: \"{{ .Values.pw | b64enc }}\"\n");

        var err = Refused(f, "template action", "--convert", Loc(f, "a.yaml", "password@1"), "a.yaml").Err;

        Assert.True(err.Contains("--convert's value at position 1 names a value extract never stores", StringComparison.Ordinal), "the message");
        Assert.True(err.Contains("a template action would break when the file is filled", StringComparison.Ordinal), "no template clause");
        NoValue((1, "", err), "template action", "S1-zq-tpl", "{{ .Values.pw | b64enc }}");
    }

    /// <summary>
    /// Brief B5f (#557), item G (GLM Minor on B5e): a placeholder is refused because it is not a secret, not because the file
    /// would stay unchanged.
    /// </summary>
    [UnixFact("full locations are POSIX paths")]
    public void APlaceholder_IsRefused_AsNoSecret()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "client_secret: S1-zq-ph\npassword: changeme\n");

        var err = Refused(f, "placeholder clause", "--convert", Loc(f, "a.yaml", "password@1"), "a.yaml").Err;

        Assert.True(err.Contains("--convert's value at position 1 names a value extract never stores", StringComparison.Ordinal), "the message");
        Assert.True(err.Contains("a placeholder is not a secret", StringComparison.Ordinal), "no placeholder clause");
        NoValue((1, "", err), "placeholder clause", "S1-zq-ph", "changeme");
    }

    [UnixFact("full locations are POSIX paths")]
    public void ASuggestedEnvEntry_ConvertsByItsId_WithTheEnvMarker()
    {
        using var f = new ScanFixture();
        var path = f.Write("c.yaml", EnvChart);
        var ids = Ids(Report(f.Run("--dry-run", "--json", "c.yaml")));
        var id = ids["services.app.environment.TOKEN_URL"];

        var run = f.Run("--json", "--convert", id, "c.yaml");

        Assert.True(run.Exit == 0, "exit");
        Assert.True(ActionAt(Report(run), "services.app.environment.TOKEN_URL") == "converted", "not converted");
        var written = File.ReadAllText(path).Split('\n');
        Assert.True(Regex.IsMatch(written[4], @"\A      - TOKEN_URL=  # tswap: [a-z0-9_-]+:env\z"), "not B5c's env marker");
        Assert.True(written[5] == "      - MODE=batch", "MODE changed");
        NoValue(run, "env by id", "B5D-MARK-env-01");
    }

    // ---------------------------------------------------------------- 4b: a conversion is safe

    [UnixFact("full locations are POSIX paths")]
    public void AConvertedSilentValue_IsRedactedInEveryKeyPath_ThatSpellsOrHoldsIt()
    {
        using var f = new ScanFixture();
        // The value is a key (spelled), and inside another key with no delimiter (held): each above a secret's item.
        f.Write("a.yaml", "client_secret: " + Secret + "\nnote: zqspelled9\nzqspelled9:\n  password: B5D-MARK-3a\n" +
            "xzqspelled9y:\n  password: B5D-MARK-3b\n");
        string[] args = ["--convert", Loc(f, "a.yaml", "note@1"), "a.yaml"];

        var dry = f.Run(["--dry-run", "--json", .. args]);
        var dryText = f.Run(["--dry-run", .. args]);
        var run = f.Run(["--json", .. args]);

        Assert.True(ActionAt(Report(dry), "note") == "converted", "not converted");
        Assert.True(ScanFixture.Items(Report(dry)).Count(i => i.GetProperty("line").GetInt32() is 4 or 6
            && i.GetProperty("action").GetString() == "converted") == 2, "the two passwords aren't converted");
        foreach (var r in new[] { dry, dryText, run })
            NoValue(r, "containment", "zqspelled9", "B5D-MARK-3a", "B5D-MARK-3b");
        Assert.True(AttachRunTests.Names(f).All(n => !n.Contains("zqspelled9", StringComparison.Ordinal)), "a secret name holds the value");
    }

    [Fact]
    public void ASuggestionInAFlowMapping_ConvertedById_IsStoredLeftInPlace()
    {
        using var f = new ScanFixture();
        const string Yaml = "client_secret: " + Secret + "\nauth: {token_url: " + Url + "}\n";
        var path = f.Write("a.yaml", Yaml);
        var id = Ids(Report(f.Run("--dry-run", "--json", "a.yaml")))["auth.token_url"];

        var run = f.Run("--json", "--convert", id, "a.yaml");

        var item = Assert.Single(ItemsAt(Report(run), "auth.token_url"));
        Assert.True(item.GetProperty("action").GetString() == "left-in-place" && item.GetProperty("reason").GetString() == "flow", "not left in place, flow");
        Assert.True(run.Exit == 3, "exit");
        Assert.Contains("a-auth-token_url", AttachRunTests.Names(f));
        Assert.True(File.ReadAllText(path).Contains("auth: {token_url: " + Url + "}\n", StringComparison.Ordinal), "the flow mapping changed");
        NoValue(run, "flow by id");
    }

    [UnixFact("full locations are POSIX paths")]
    public void ASilentValueInAFlowMapping_ConvertedByLocation_IsStoredLeftInPlace()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "client_secret: " + Secret + "\ncfg: {mode: zqflow0001}\n");

        var run = f.Run("--json", "--convert", Loc(f, "a.yaml", "cfg.mode@1"), "a.yaml");

        var item = Assert.Single(ItemsAt(Report(run), "cfg.mode"));
        Assert.True(item.GetProperty("action").GetString() == "left-in-place" && item.GetProperty("reason").GetString() == "flow", "not left in place, flow");
        Assert.True(run.Exit == 3, "exit");
        Assert.Contains("a-cfg-mode", AttachRunTests.Names(f));
        Assert.True(File.ReadAllText(path).Contains("cfg: {mode: zqflow0001}", StringComparison.Ordinal), "the flow mapping changed");
        NoValue(run, "flow by location", "zqflow0001");
    }

    [UnixFact("full locations are POSIX paths")]
    public void TheSameValueInACommentElsewhere_IsStillAnElsewhereItem()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "client_secret: " + Secret + "\nnote: zqcomment9\n# was zqcomment9 before\n");

        var run = f.Run("--dry-run", "--json", "--convert", Loc(f, "a.yaml", "note@1"), "a.yaml");

        var report = Report(run);
        Assert.True(ActionAt(report, "note") == "converted", "not converted");
        Assert.True(ScanFixture.Items(report).Any(i => i.GetProperty("keyPath").GetString() == "(comment)"
            && i.TryGetProperty("reason", out var r) && r.GetString() == "elsewhere"), "the comment isn't an elsewhere item");
        Assert.True(run.Exit == 3, "exit");
        NoValue(run, "comment", "zqcomment9");
    }

    [Fact]
    public void ConvertingASuggestion_WhoseValueAnEnvEntrysNameHolds_LeavesThatEntryInPlace()
    {
        using var f = new ScanFixture();
        const string Yaml = "client_secret: " + Secret + "\nauth_host: zqhost.example.com\nservices:\n  app:\n    environment:\n" +
            "      - zqhost.example.com_TOKEN=B5D-MARK-env-02\n";
        var path = f.Write("a.yaml", Yaml);
        var dry = Report(f.Run("--dry-run", "--json", "a.yaml"));
        Assert.True(Ids(dry).ContainsKey("auth_host"), "auth_host isn't a suggestion");
        Assert.True(ScanFixture.Items(dry).Any(i => i.GetProperty("line").GetInt32() == 6 && i.GetProperty("action").GetString() == "converted"),
            "the env entry isn't converted without --convert");

        var run = f.Run("--json", "--convert", Ids(dry)["auth_host"], "a.yaml");

        var report = Report(run);
        var env = Assert.Single(ScanFixture.Items(report), i => i.GetProperty("line").GetInt32() == 6);
        Assert.True(env.GetProperty("action").GetString() == "left-in-place" && env.GetProperty("reason").GetString() == "position", "the entry isn't left in place");
        Assert.True(run.Exit == 3, "exit");
        Assert.True(File.ReadAllText(path).Split('\n')[5] == "      - zqhost.example.com_TOKEN=B5D-MARK-env-02", "the entry changed");
        Assert.True(AttachRunTests.Names(f).All(n => !n.Contains("zqhost", StringComparison.Ordinal)), "a secret name holds the value");
        NoValue(run, "env name", "zqhost.example.com", "zqhost", "B5D-MARK-env-02");
    }

    // ---------------------------------------------------------------- decision 5: a secret-shaped value under an attach entry

    [UnixFact(AttachRunTests.Unix)]
    public void ASecretShapedValueUnderAnEntry_TheWarningComesFirst_AsWithoutConvert()
    {
        var chart = "client_secret: " + Secret + "\ntoken_url: " + Samples.Ghp + "\n";
        (int Exit, string Out, string Text, List<string> Names, string? Field) Real(bool convert)
        {
            using var f = new ScanFixture();
            f.Write("a.yaml", chart);
            AttachRunTests.Plant(f, Samples.Ghp);
            var run = f.Run(convert ? ["--json", "--convert", Loc(f, "a.yaml", "token_url@1"), "a.yaml"] : ["--json", "a.yaml"]);
            NoValue(run, "ghp, convert " + convert, Samples.Ghp);
            var notes = AttachRunTests.Notes(Report(run));
            Assert.Contains(("attach-refused", (string?)"never-suggest"), notes);
            Assert.DoesNotContain(("attach-refused", (string?)"convert-option"), notes);
            return (run.Exit, run.Out, AttachRunTests.Text(f), AttachRunTests.Names(f), AttachRunTests.Field(f, "a-client_secret", "token_url"));
        }

        var without = Real(false);
        var with = Real(true);

        Assert.True(with.Exit == without.Exit, "the exit code differs");
        Assert.True(with.Out == without.Out, "the report differs");
        Assert.True(with.Text == without.Text, "the file differs");
        Assert.True(with.Names.SequenceEqual(without.Names), "the vault's names differ");
        Assert.True(with.Field is null && without.Field is null, "a field was written");
    }

    /// <summary>
    /// Round 1 (GLM I1, the owner's ruling) with decision 5: a secret-shaped value under an excluded key and an attach entry
    /// (today left in place, excluded-shape, with the entry's not-a-setting-key note) is converted by --convert, and the
    /// entry's note stays as today's.
    /// </summary>
    [UnixFact(AttachRunTests.Unix)]
    public void AnExcludedShapeUnderAnEntry_IsConverted_TheEntrysNoteStays()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "client_secret: " + Secret + "\ntoken_url: " + Samples.Ghp + "\n");
        f.Rules.WithFile($"{{\"attach_settings\": [{AttachRunTests.EntryJson(f, Samples.Ghp)}], \"exclude_keys\": [\"token url\"]}}");
        var before = f.Run("--dry-run", "--json", "a.yaml");
        Assert.True(ActionAt(Report(before), "token_url") == "left-in-place", "without --convert: not left in place");
        Assert.Equal([("attach-refused", (string?)"not-a-setting-key")], AttachRunTests.Notes(Report(before)));

        var run = f.Run("--json", "--convert", Loc(f, "a.yaml", "token_url@1"), "a.yaml");

        Assert.True(run.Exit == 0, "exit");
        var report = Report(run);
        Assert.True(ActionAt(report, "token_url") == "converted", "not converted");
        Assert.Equal([("attach-refused", (string?)"not-a-setting-key")], AttachRunTests.Notes(report));
        Assert.Null(AttachRunTests.Field(f, "a-client_secret", "token_url"));
        Assert.True(!File.ReadAllText(path).Contains(Samples.Ghp, StringComparison.Ordinal), "the value is still in the file");
        NoValue(before, "excluded under an entry, before", Samples.Ghp);
        NoValue(run, "excluded under an entry", Samples.Ghp);
    }

    /// <summary>
    /// Round 1 (GLM M4): every reachable kind of non-suggestion a full location converts under an attach entry, and the
    /// entry's note today (SettingShapes.LocationVerdict, without --convert): the conversion keeps that note, so a change
    /// to LocationVerdict that gives these values another reason fails here.
    /// </summary>
    [UnixTheory(AttachRunTests.Unix)]
    [InlineData("silent, no K", "endpoint_mode", "zqsilent77", "", "")]
    [InlineData("suspicious, no K", "blob", "aB3dE6gH9jK2mN5pQ8rStU7vWxYz12", "", "suspicious")]
    [InlineData("K, silent under an exclusion", "token_url", "https://auth.example.com/zq-ex-1", ", \"exclude_keys\": [\"token url\"]", "")]
    [InlineData("K, suspicious under an exclusion", "token_url", "aB3dE6gH9jK2mN5pQ8rStU7vWxYz12", ", \"exclude_keys\": [\"token url\"]", "suspicious")]
    [InlineData("K, excluded shape (stored)", "token_url", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", ", \"exclude_keys\": [\"token url\"]", "left-in-place")]
    public void ANonSuggestionUnderAnEntry_ConvertedByLocation_KeepsTodaysNote(string row, string key, string value, string rules, string action)
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "client_secret: " + Secret + "\n" + key + ": " + value + "\n");
        f.Rules.WithFile($"{{\"attach_settings\": [{AttachRunTests.EntryJson(f, value, key + "@1")}]{rules}}}");
        var before = Report(f.Run("--dry-run", "--json", "a.yaml"));
        var items = ItemsAt(before, key);
        Assert.True(action.Length == 0 ? items.Count == 0 : Assert.Single(items).GetProperty("action").GetString() == action, row + ": today's outcome");
        Assert.True(Ids(before).Count == 0, row + ": a suggestion");
        var today = AttachRunTests.Notes(before);
        Assert.True(today.SequenceEqual([("attach-refused", (string?)"not-a-setting-key")]), row + ": today's note");

        var run = f.Run("--json", "--convert", Loc(f, "a.yaml", key + "@1"), "a.yaml");

        Assert.True(run.Exit == 0, row + ": exit");
        var report = Report(run);
        Assert.True(ActionAt(report, key) == "converted", row + ": not converted");
        Assert.True(AttachRunTests.Notes(report).SequenceEqual(today), row + ": the note changed");
        Assert.True(!File.ReadAllText(path).Contains(value, StringComparison.Ordinal), row + ": the value is still in the file");
        NoValue(run, row, value);
    }

    // ---------------------------------------------------------------- brief B5e item 2: a named value is never stored as a field

    private const string SeeDocs = "  # tswap: see docs";

    /// <summary>One run's outcome at <paramref name="key"/>: exit, action|reason, the attach notes, the file, the vault, the field.</summary>
    private sealed record Outcome(int Exit, string Item, List<(string Code, string? Reason)> Notes, string Text, List<string> Names, string? Field,
        int WouldAttach);

    /// <param name="target">Whether the chart has the secret line a field would go to (a real run then stores it).</param>
    private static Outcome RunAt(ScanFixture f, string key, bool dry, bool convert, string row, bool target, params string[] hidden)
    {
        List<string> args = ["--json"];
        if (dry)
            args.Add("--dry-run");
        if (convert)
            args.AddRange(["--convert", Loc(f, "a.yaml", key + "@1")]);
        args.Add("a.yaml");
        var run = f.Run([.. args]);
        var text = f.Run([.. args.Where(a => a != "--json")]);
        NoValue(run, row, hidden);
        NoValue(text, row + " (text)", hidden);
        var report = Report(run);
        var all = ItemsAt(report, key);
        var item = Assert.Single(all, i => i.GetProperty("action").GetString() != "would-attach");
        var wouldAttach = all.Count(i => i.GetProperty("action").GetString() == "would-attach");
        Assert.True(AttachRunTests.WouldAttachLines(text.Out) == wouldAttach, row + ": text and --json differ on would-attach");
        Assert.True(wouldAttach == 0 || (dry && !convert), row + ": would attach");
        var names = AttachRunTests.Names(f);
        // Round 1 (MiMo M3): a real run's field check is never vacuous: the target secret is in the vault first.
        if (!dry && target)
            Assert.True(names.Contains("a-client_secret"), row + ": the target secret isn't stored");
        return new Outcome(run.Exit, item.GetProperty("action").GetString() + "|" + (item.TryGetProperty("reason", out var r) ? r.GetString() : null),
            [.. AttachRunTests.Notes(report).Where(n => n.Code == "attach-refused")], AttachRunTests.Text(f), names,
            !dry && target ? AttachRunTests.Field(f, "a-client_secret", key) : null, wouldAttach);
    }

    /// <summary>
    /// Brief B5e (#557) item 2 (GLM M2 on B5d): a value left in place for <c>marker-text</c> (no suggestion, so only a full
    /// location names it) under a would-attach entry: with --convert it is stored, left in place, no field, note
    /// <c>convert-option</c>, exit 3, in the dry run and the real run alike. Without --convert a real run attaches it.
    /// </summary>
    [UnixFact(AttachRunTests.Unix)]
    public void AMarkerTextValue_NamedUnderAWouldAttachEntry_IsStored_NoField()
    {
        var chart = "client_secret: " + Secret + "\ntoken_url: " + Url + SeeDocs + "\n";
        Outcome Once(bool dry, bool convert)
        {
            using var f = new ScanFixture();
            f.Write("a.yaml", chart);
            AttachRunTests.Plant(f, Url);
            return RunAt(f, "token_url", dry, convert, $"would-attach, dry {dry}, convert {convert}", target: true);
        }

        var real = Once(dry: false, convert: true);
        Assert.True(real.Field is null, "field written");
        var dry = Once(dry: true, convert: true);
        foreach (var (o, run) in new[] { (dry, "dry"), (real, "real") })
        {
            Assert.True(o.Item == "left-in-place|marker-text", run + ": not left in place, marker-text");
            Assert.True(o.Notes.SequenceEqual([("attach-refused", (string?)SettingShapes.ConvertOption)]), run + ": the note isn't convert-option");
            Assert.True(o.Exit == 3, run + ": exit");
            Assert.True(o.Text.Contains("\ntoken_url: " + Url + SeeDocs + "\n", StringComparison.Ordinal), run + ": the value isn't left in place");
        }
        Assert.Contains("a-token_url", real.Names);

        var without = Once(dry: false, convert: false);
        Assert.True(without.Field == Url, "without --convert: no field");
        Assert.DoesNotContain("a-token_url", without.Names);
    }

    /// <summary>
    /// Brief B5e (#557) item 2: the same value under entries whose verdict is no-shape, no-target or value-changed: stored,
    /// no field, the note unchanged, with and without --convert (value-changed: real runs only; its dry run shows
    /// would-attach without --convert and convert-option with it).
    /// </summary>
    [UnixTheory(AttachRunTests.Unix)]
    [InlineData("no-shape", "token_ttl", "hello there", true, null)]
    [InlineData("no-target", "token_url", Url, false, null)]
    [InlineData("value-changed", "token_url", Url, true, "https://idp.example.com/zq-other")]
    public void AMarkerTextValue_NamedUnderAnotherVerdict_KeepsTheNote_NoField(string note, string key, string value, bool secretLine, string? macValue)
    {
        var chart = (secretLine ? "client_secret: " + Secret + "\n" : "") + key + ": " + value + SeeDocs + "\n";
        Outcome Once(bool dry, bool convert)
        {
            using var f = new ScanFixture();
            f.Write("a.yaml", chart);
            AttachRunTests.Plant(f, macValue ?? value, key + "@1");
            return RunAt(f, key, dry, convert, $"{note}, dry {dry}, convert {convert}", secretLine, value);
        }

        foreach (var convert in new[] { false, true })
        {
            var o = Once(dry: false, convert);
            var row = $"{note}, convert {convert}";
            Assert.True(o.Item == "left-in-place|marker-text", row + ": not left in place, marker-text");
            Assert.True(o.Notes.SequenceEqual([("attach-refused", (string?)note)]), row + ": the note changed");
            Assert.True(o.Field is null, row + ": field written");
            Assert.Contains("a-" + key, o.Names);
            Assert.True(o.Text.Contains(key + ": " + value + SeeDocs + "\n", StringComparison.Ordinal), row + ": the value isn't left in place");
            if (macValue is null)
                Assert.True(Once(dry: true, convert).Notes.SequenceEqual(o.Notes), row + ": the dry run's note differs");
        }
        if (macValue is not null)
        {
            // Round 1 (MiMo M2): the dry run without --convert shows the would-attach line, and no note.
            var dryWithout = Once(dry: true, convert: false);
            Assert.True(dryWithout.WouldAttach == 1, "value-changed, dry: no would-attach line without --convert");
            Assert.True(dryWithout.Notes.Count == 0, "value-changed, dry: a note without --convert");
            Assert.True(Once(dry: true, convert: true).Notes.SequenceEqual([("attach-refused", (string?)SettingShapes.ConvertOption)]),
                "value-changed, dry: not convert-option with --convert");
        }
    }

    // ---------------------------------------------------------------- brief B5e item 3: the guards B5d left unpinned

    /// <summary>
    /// Brief B5e (#557) item 3: a value under an attach entry at a setting key that is an item with a K hit and no row but
    /// not stored (here a hand-built suspicious judgement; through a scan such a value is converted, stored or a suggestion)
    /// is an internal error.
    /// </summary>
    [Fact]
    public void AnUnstoredValueUnderAnEntry_AtASettingKey_IsAnInternalError()
    {
        const string yaml = "token_url: zq-hand-built-1\n";
        var scalar = YamlScalarReader.Read(yaml).Scalars.Single(s => !s.IsKey);
        var j = new ExtractScan.ScalarJudgement(scalar, new ScalarContext(InputFormat.Yaml, false, yaml), ExtractRules.BuiltIn,
            new Judgement(RuleHits.K, TableRow.None, TableCell.Suspicious, ItemAction.Suspicious, null, false));
        Assert.False(ExtractConversion.IsNotASettingKey(j.Judgement, scalar), "the judgement isn't at a setting key");
        var thrown = Assert.Throws<InvalidOperationException>(() => ExtractConversion.Resolve(new ConvertRequest(true, []),
            new Dictionary<object, string>(ReferenceEqualityComparer.Instance) { [scalar] = "s-0000" },
            [new ExtractConversion.FileScalars(null!, [j])], new HashSet<object>(ReferenceEqualityComparer.Instance) { scalar }));
        Assert.True(thrown.Message == "A value under an attach entry with no today's reason.", "another message");
    }

    /// <summary>
    /// Brief B5e (#557) item 3: a value under an entry whose note is never-suggest (a k8s-data value) is identical with and
    /// without --convert: stored, left in place, note never-suggest.
    /// </summary>
    [UnixFact(AttachRunTests.Unix)]
    public void AK8sDataValue_NamedUnderANeverSuggestEntry_IsAsWithoutConvert()
    {
        var encoded = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Url));
        var chart = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: zq-app\ndata:\n  token_url: " + encoded + "\n";
        Outcome Once(bool dry, bool convert)
        {
            using var f = new ScanFixture();
            f.Write("a.yaml", chart);
            AttachRunTests.Plant(f, encoded, "data.token_url@1");
            return RunAt(f, "data.token_url", dry, convert, $"never-suggest, dry {dry}, convert {convert}", false, encoded);
        }

        foreach (var dry in new[] { true, false })
        {
            var without = Once(dry, convert: false);
            var with = Once(dry, convert: true);
            var row = $"never-suggest, dry {dry}";
            Assert.True(with.Notes.SequenceEqual([("attach-refused", (string?)"never-suggest")]), row + ": the note isn't never-suggest");
            Assert.True(with.Notes.SequenceEqual(without.Notes), row + ": the notes differ");
            Assert.True(with.Item == "left-in-place|k8s-data" && with.Item == without.Item, row + ": not left in place, k8s-data");
            Assert.True(with.Exit == without.Exit && with.Text == without.Text && with.Text == chart, row + ": the exit or the file differs");
            Assert.True(with.Names.SequenceEqual(without.Names), row + ": the vault differs");
            Assert.True(dry || with.Names.Any(n => n.EndsWith("token_url", StringComparison.Ordinal)), row + ": not stored");
            Assert.True(with.Field is null && without.Field is null, row + ": field written");
        }
    }

    /// <summary>
    /// Round 1 (GLM M2), the brief's trap: a never-suggest cause known only after the run's values are collected. The
    /// secret's value is in the marker-text value's key path and field name (<c>token_url</c>): with --convert its note is
    /// never-suggest (not convert-option), it is left in place (marker-text) and stored, and no field is written. Round 3
    /// (GLM M1): the row <c>token_url</c> is also found by the fingerprint scan (HoldsKnownValue); the row <c>Token</c> only
    /// by the redaction, which ignores case (the fingerprints don't). Round 3 (MiMo I1): the secret's own value is in no
    /// output, text or --json, and in no name.
    /// </summary>
    [UnixTheory(AttachRunTests.Unix)]
    [InlineData("found by fingerprint and redaction", "token_url")]
    [InlineData("found by the redaction only", "Token")]
    public void AMarkerTextValue_NeverSuggestByARunValueInItsKey_KeepsItsNote(string cause, string secret)
    {
        var chart = "client_secret: " + secret + "\ntoken_url: " + Url + SeeDocs + "\n";
        foreach (var dry in new[] { true, false })
        {
            var row = $"{cause}, dry {dry}";
            using var f = new ScanFixture();
            f.Write("a.yaml", chart);
            AttachRunTests.Plant(f, Url);
            List<string> args = ["--convert", Loc(f, "a.yaml", "token_url@1"), "a.yaml"];
            if (dry)
                args.Insert(0, "--dry-run");
            var run = f.Run(["--json", .. args]);
            var text = f.Run([.. args]);
            NoValue(run, row, secret);
            NoValue(text, row + " (text)", secret);
            var report = Report(run);
            Assert.True(AttachRunTests.Notes(report).Where(n => n.Code == "attach-refused").SequenceEqual([("attach-refused", (string?)"never-suggest")]),
                row + ": the note isn't never-suggest (" + string.Join(",", AttachRunTests.Notes(report).Select(n => n.Reason)) + ")");
            var line2 = ScanFixture.Items(report).Where(i => i.GetProperty("line").GetInt32() == 2).ToList();
            Assert.True(line2.Any(i => i.GetProperty("action").GetString() == "left-in-place" && i.GetProperty("reason").GetString() == "marker-text"),
                row + ": not left in place, marker-text");
            Assert.True(AttachRunTests.Text(f).Contains("\ntoken_url: " + Url + SeeDocs + "\n", StringComparison.Ordinal), row + ": the value isn't left in place");
            var names = AttachRunTests.Names(f);
            Assert.True(names.All(n => !n.Contains(secret, StringComparison.OrdinalIgnoreCase)), row + ": a name holds the secret");
            if (dry)
                continue;
            Assert.True(names.Contains("a-client_secret"), row + ": the target secret isn't stored");
            Assert.True(names.Count == 2, row + ": the marker-text value isn't stored");
            Assert.True(AttachRunTests.Field(f, "a-client_secret", "token_url") is null, row + ": field written");
        }
    }

    /// <summary>
    /// Round 3 ruling: a placeholder the run stores anyway (a Kubernetes Secret's <c>stringData</c> value is stored whatever it
    /// holds) is not refused: --convert keeps B5d's outcome for a value already converted.
    /// </summary>
    [UnixFact("full locations are POSIX paths")]
    public void AStoredPlaceholder_ByFullLocation_IsNotRefused()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "kind: Secret\nstringData:\n  password: \"***\"\n");
        var run = f.Run("--dry-run", "--json", "--convert", Loc(f, "a.yaml", "stringData.password@1"), "a.yaml");
        Assert.True(run.Exit == 0, "exit");
        Assert.True(ActionAt(Report(run), "stringData.password") == "converted", "not converted");
        NoValue(run, "stored placeholder", "***");
    }
}
