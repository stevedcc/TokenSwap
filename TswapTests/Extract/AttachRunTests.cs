using System.Text;
using System.Text.Json;
using SecretLocator;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Agent;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3b (#171), Task 3: fill-time attach through <c>extract</c>, entries planted in the rules file over
/// <see cref="FakeRulesFileSystem"/> with a real MAC under the test vault's key. Every row with an applied entry is
/// [UnixFact]: an entry names a POSIX real path. Every row checks I4 over its output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class AttachRunTests : IDisposable
{
    public void Dispose()
    {
        ExtractScan.VaultForTests = null;
        ExtractCommand.FileFactsForTests = null;
        ExtractWrite.BeforeRereadForTests = null;
        ExtractWrite.BeforeOpenForTests = null;
        ExtractCommand.ResultObserverForTests = null;
    }

    internal const string Unix = "the operator rules file is POSIX (D9): there is none on Windows";
    internal const string Id = "0123456789abcdef";
    internal const string Url = "https://auth.example.com/oauth/token";
    internal const string Label = "extract:" + Id;

    internal static string Mac(ScanFixture f, string value, string id = Id)
    {
        using var key = AttachMacKey.Derive(f.VaultKey);
        return AttachMac.Compute(key, id, value);
    }

    internal static string EntryJson(ScanFixture f, string macValue, string keyPart = "token_url@1", string file = "a.yaml", string id = Id) =>
        $"{{\"id\": \"{id}\", \"location\": \"{f.Root}/{file}#{keyPart}\", \"value_mac\": \"{Mac(f, macValue, id)}\"}}";

    /// <summary>Plants one entry at <c>&lt;root&gt;/&lt;file&gt;#&lt;keyPart&gt;</c> whose MAC is <paramref name="value"/>'s.</summary>
    internal static void Plant(ScanFixture f, string value, string keyPart = "token_url@1", string file = "a.yaml") =>
        f.Rules.WithFile($"{{\"attach_settings\": [{EntryJson(f, value, keyPart, file)}]}}");

    internal static int WouldAttachLines(string stdout) =>
        stdout.Split('\n').Count(l => l.StartsWith("      would attach (if the value is the one typed at rule add) to ", StringComparison.Ordinal));

    private const string NoTarget = "  \u00b7 line 2  token_url: the attach rule for this location does nothing (no secret sits beside it)\n";

    internal const string AttachedLine = "  \u2713 line 2  token_url: kept in place as a setting (an operator rule; not stored)\n";

    private static string MarkerFile => "token: \"\"  # tswap: s1\ntoken_url: " + Url + "\n";

    internal const string Chart = "token: q9z-secret-1\ntoken_url: " + Url + "\n";

    internal static void NoValue((int Exit, string Out, string Err) run, string row, params string[] values) =>
        ExtractVaultTests.NoValue(run, row, [Url, .. values]);

    internal static List<string> Names(ScanFixture f) =>
        [.. f.Machine.Ok("", "names").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(l => l.Split(' ')[0])];

    /// <summary><c>field show NAME --history --json</c>.</summary>
    internal static JsonElement Fields(ScanFixture f, string name) =>
        JsonDocument.Parse(f.Machine.Ok("", "field", "show", name, "--history", "--json")).RootElement.Clone();

    internal static string? Field(ScanFixture f, string name, string field) =>
        Fields(f, name).TryGetProperty("fields", out var fields) && fields.TryGetProperty(field, out var v) ? v.GetString() : null;

    internal static List<JsonElement> History(ScanFixture f, string name, string field) =>
        Fields(f, name).TryGetProperty("history", out var all) && all.TryGetProperty(field, out var h) ? [.. h.EnumerateArray()] : [];

    internal static JsonElement Json(ScanFixture f, params string[] args) =>
        JsonDocument.Parse(f.Run(["--json", .. args]).Out).RootElement.Clone();

    internal static List<(string Code, string? Reason)> Notes(JsonElement report) =>
        [.. report.GetProperty("notes").EnumerateArray().Select(n =>
            (n.GetProperty("code").GetString()!, n.TryGetProperty("reason", out var r) ? r.GetString() : null))];

    internal static List<JsonElement> ItemsAt(JsonElement report, string keyPath) =>
        [.. ScanFixture.Items(report).Where(i => i.GetProperty("keyPath").GetString() == keyPath)];

    internal static string Text(ScanFixture f, string name = "a.yaml") => File.ReadAllText(Path.Combine(f.Root, name));

    // ---------------------------------------------------------------- attaching

    [UnixFact(Unix)]
    public void Attaches() => AttachesOn(ProcessHardening.Platform.Linux);

    [UnixFact(Unix)]
    public void Attaches_MacOs() => AttachesOn(ProcessHardening.Platform.MacOs);

    private static void AttachesOn(ProcessHardening.Platform platform)
    {
        using var f = new ScanFixture { Platform = platform };
        Plant(f, Url);
        f.Write("a.yaml", Chart);

        var run = f.Run("a.yaml");

        Assert.Equal(0, run.Exit);
        Assert.Contains(AttachedLine, run.Out);
        Assert.Contains("      attached to a-token as field token_url\n", run.Out);
        Assert.True(Text(f).EndsWith("\ntoken_url: " + Url + "\n", StringComparison.Ordinal), "the span changed");
        Assert.True(!Text(f).Contains("q9z-secret-1", StringComparison.Ordinal), "the token is still in the file");
        Assert.DoesNotContain("a-token_url", Names(f));
        Assert.True(Field(f, "a-token", "token_url") == Url, "the field holds another value");
        Assert.Equal(Label, Assert.Single(History(f, "a-token", "token_url")).GetProperty("by").GetString());
        NoValue(run, "attaches", "q9z-secret-1");
    }

    [UnixFact(Unix)]
    public void ValueChanged()
    {
        using var f = new ScanFixture();
        Plant(f, "https://auth.example.com/other");
        f.Write("a.yaml", Chart);

        var run = f.Run("a.yaml");

        Assert.Equal(0, run.Exit);
        // Brief B5b (#557), item 1: a setting no entry attaches stays in the file, not stored, and is suggested.
        Assert.True(run.Out.Contains("  a.yaml line 2: token_url@1 (url)\n", StringComparison.Ordinal), "no suggestion");
        Assert.Contains("  \u00b7 line 2  token_url: the attach rule for this location does nothing (the value, or the vault key, differs from the one typed at rule add; if the setting is right, add the location again)\n", run.Out);
        Assert.Contains($"    sudo tswap extract rule add attach-setting '{f.Root}/a.yaml#token_url@1'\n", run.Out);
        Assert.DoesNotContain("a-token_url", Names(f));
        Assert.Null(Field(f, "a-token", "token_url"));
        Assert.True(Text(f).EndsWith("\ntoken_url: " + Url + "\n", StringComparison.Ordinal), "token_url left the file");
        NoValue(run, "value changed", "q9z-secret-1");
    }

    [UnixFact(Unix)]
    public void OtherVaultKey()
    {
        using var f = new ScanFixture();
        using var other = AttachMacKey.Derive([.. Enumerable.Range(1, 32).Select(i => (byte)i)]);
        f.Rules.WithFile($"{{\"attach_settings\": [{{\"id\": \"{Id}\", \"location\": \"{f.Root}/a.yaml#token_url@1\", " +
            $"\"value_mac\": \"{AttachMac.Compute(other, Id, Url)}\"}}]}}");
        f.Write("a.yaml", Chart);

        var run = f.Run("--json", "a.yaml");
        var report = JsonDocument.Parse(run.Out).RootElement;

        Assert.Contains(("attach-refused", "value-changed"), Notes(report));
        Assert.Null(Field(f, "a-token", "token_url"));
        // Brief B5b (#557), item 1: not stored; a suggestion, no item.
        Assert.Empty(ItemsAt(report, "token_url"));
        Assert.True(report.GetProperty("possiblySettings").EnumerateArray().Single().GetProperty("keyPath").GetString() == "token_url", "no suggestion");
        NoValue(run, "other vault key", "q9z-secret-1");
    }

    [UnixFact(Unix)]
    public void SwappedAfterRuleAdd()
    {
        using var f = new ScanFixture();
        Plant(f, "https://auth.example.com/a");
        f.Write("a.yaml", "token: q9z-secret-1\ntoken_url: https://auth.example.com/b\n");

        var run = f.Run("--json", "a.yaml");

        Assert.Contains(("attach-refused", "value-changed"), Notes(JsonDocument.Parse(run.Out).RootElement));
        Assert.Null(Field(f, "a-token", "token_url"));
        NoValue(run, "swapped", "q9z-secret-1", "https://auth.example.com/b");
    }

    /// <summary>One entry per reason; each its own fixture; the value's ordinary outcome; no field.</summary>
    [UnixFact(Unix)]
    public void EachRefusal()
    {
        var cases = new (string Row, string Text, string Key, string Reason, string? Action, string Rules, string Stored)[]
        {
            ("not-in-file", "token: q9z-secret-1\nother: x\n", "token_url", "not-in-file", null, "", ""),
            ("non-K key", "token: q9z-secret-1\nendpoint_url: " + Url + "\n", "endpoint_url", "not-a-setting-key", null, "", ""),
            ("K under an exclusion", Chart, "token_url", "not-a-setting-key", null, ", \"exclude_keys\": [\"token url\"]", ""),
            ("V", "token: q9z-secret-1\ntoken_url: ghp_abcdefghijklmnopqrstuvwxyz0123456789\n", "token_url", "never-suggest", "converted", "", ""),
            ("a stored value", "token: q9z-secret-1\ntoken_url: https://auth.example.com/zq9-stored-55\n", "token_url", "never-suggest",
                "converted", "", "zq9-stored-55"),
            ("a planned value", "password: zq9-planned-66\ntoken: q9z-secret-1\ntoken_url: https://auth.example.com/zq9-planned-66\n",
                "token_url", "never-suggest", "converted", "", ""),
            ("no-shape", "token: q9z-secret-1\ntoken_url: notaurl\n", "token_url", "no-shape", "converted", "", ""),
            // Brief B5b (#557), item 1: a setting with no target stays in the file (no item).
            ("no-target", "token_url: " + Url + "\n", "token_url", "no-target", null, "", ""),
        };
        foreach (var c in cases)
        {
            using var f = new ScanFixture();
            if (c.Stored.Length > 0)
                f.Machine.Ok(c.Stored, "ingest", "held");
            var line = c.Text.Split('\n').FirstOrDefault(l => l.StartsWith(c.Key + ": ", StringComparison.Ordinal));
            var macValue = line is null ? Url : line[(c.Key.Length + 2)..];
            f.Rules.WithFile($"{{\"attach_settings\": [{EntryJson(f, macValue, c.Key + "@1")}]{c.Rules}}}");
            f.Write("a.yaml", c.Text);
            string[] values = ["q9z-secret-1", "zq9-stored-55", "zq9-planned-66", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"];

            var run = f.Run("--json", "a.yaml");
            var report = JsonDocument.Parse(run.Out).RootElement;

            Assert.True(Notes(report).Contains(("attach-refused", c.Reason)), c.Row + ": no note");
            var items = ItemsAt(report, c.Key);
            Assert.True(c.Action is null ? items.All(i => i.GetProperty("action").GetString() != "attached")
                : items.Any(i => i.GetProperty("action").GetString() == c.Action), c.Row + ": outcome");
            Assert.True(ScanFixture.Items(report).All(i => i.GetProperty("action").GetString() != "attached"), c.Row + ": attached");
            if (Names(f).Contains("a-token"))
                Assert.True(Field(f, "a-token", c.Key) is null, c.Row + ": field written");
            NoValue(run, c.Row, values);
        }
    }

    [UnixFact(Unix)]
    public void NeverSuggest_BlocksEvenWithTheRightMac()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        f.Machine.Ok(Url, "ingest", "other");
        f.Write("a.yaml", Chart);

        var run = f.Run("--json", "a.yaml");
        var report = JsonDocument.Parse(run.Out).RootElement;

        Assert.Contains(("attach-refused", "never-suggest"), Notes(report));
        var item = Assert.Single(ItemsAt(report, "token_url"));
        Assert.Equal("converted", item.GetProperty("action").GetString());
        Assert.Equal("other", item.GetProperty("name").GetString());
        Assert.Equal("vault", item.GetProperty("reused").GetString());
        Assert.Null(Field(f, "a-token", "token_url"));
        NoValue(run, "never-suggest right mac", "q9z-secret-1");
    }

    [UnixFact(Unix)]
    public void EncodedSecret_NeverSuggest()
    {
        foreach (var (row, value) in new[]
                 {
                     ("percent-encoded", "https://auth.example.com/deep%2Dhidden%2Dtoken%2D77"),
                     ("format-split", "https://auth.example.com/deep\u200b-hidden-token-77"),
                 })
        {
            foreach (var real in new[] { false, true })
            {
                using var f = new ScanFixture();
                f.Machine.Ok("deep-hidden-token-77", "ingest", "held");
                Plant(f, value);
                f.Write("a.yaml", "token: q9z-secret-1\ntoken_url: " + value + "\n");

                var run = real ? f.Run("a.yaml") : f.Run("--dry-run", "a.yaml");

                Assert.True(WouldAttachLines(run.Out) == 0, row + ": would attach");
                Assert.True(!run.Out.Contains("kept in place as a setting", StringComparison.Ordinal), row + ": attached");
                Assert.True(run.Out.Contains("  \u00b7 line 2  token_url: the attach rule for this location does nothing (the value there may be a secret;",
                    StringComparison.Ordinal), row + ": no never-suggest note");
                if (real)
                    Assert.True(Field(f, "a-token", "token_url") is null, row + ": field written");
                NoValue(run, row, "deep-hidden-token-77", value, "q9z-secret-1");
            }
        }
    }

    /// <summary>
    /// D5.10: a stored value that begins inside the attached span and runs into the next token (a cross-token hit) makes
    /// an elsewhere item on the attached scalar, which withdraws the attachment.
    /// </summary>
    [UnixFact(Unix)]
    public void ElsewhereInAttachedSpan_Drops()
    {
        using var f = new ScanFixture();
        const string Secret = "oauth/token  # zz-note-91";
        const string Text0 = "token: q9z-secret-1\ntoken_url: " + Url + "  # zz-note-91\n";
        f.Machine.Ok(Secret, "ingest", "cross");
        Plant(f, Url);
        f.Write("a.yaml", Text0);

        var run = f.Run("a.yaml");
        f.Write("a.yaml", Text0);
        var json = f.Run("--json", "a.yaml");

        Assert.Equal(3, run.Exit);
        Assert.True(Field(f, "a-token", "token_url") is null, "field written");
        Assert.True(Text(f).EndsWith("\ntoken_url: " + Url + "  # zz-note-91\n", StringComparison.Ordinal), "the span changed");
        Assert.DoesNotContain("a-token_url", Names(f));
        Assert.DoesNotContain("kept in place as a setting", run.Out);
        Assert.DoesNotContain("attached to", run.Out);
        var report = JsonDocument.Parse(json.Out).RootElement;
        Assert.True(ScanFixture.Items(report).All(i => i.GetProperty("action").GetString() != "attached"), "an attachment in --json");
        var item = Assert.Single(ItemsAt(report, "token_url"));
        Assert.Equal("elsewhere", item.GetProperty("reason").GetString());
        Assert.Equal("cross", item.GetProperty("name").GetString());
        NoValue(run, "elsewhere in span", Secret, "q9z-secret-1");
        NoValue(json, "elsewhere in span (json)", Secret, "q9z-secret-1");
    }

    /// <summary>
    /// Brief B5f (#557), item A: a value planned in this run that isn't secret-like (stored by its key word only) lists no
    /// repeats, but one that begins inside an attached span still makes the elsewhere item that withdraws the attachment
    /// (fail-closed: the field would hold part of a secret).
    /// </summary>
    [UnixFact(Unix)]
    public void AWeakPlannedValue_InAttachedSpan_StillDrops()
    {
        using var f = new ScanFixture();
        const string Weak = "oauth/token  # zz-note-92";
        const string Text0 = "password: \"" + Weak + "\"\ntoken: q9z-secret-1\ntoken_url: " + Url + "  # zz-note-92\n";
        Plant(f, Url);
        f.Write("a.yaml", Text0);

        var run = f.Run("a.yaml");
        f.Write("a.yaml", Text0);
        var json = f.Run("--json", "a.yaml");

        Assert.True(Field(f, "a-token", "token_url") is null, "field written");
        Assert.DoesNotContain("attached to", run.Out);
        var report = JsonDocument.Parse(json.Out).RootElement;
        Assert.True(ScanFixture.Items(report).All(i => i.GetProperty("action").GetString() != "attached"), "an attachment in --json");
        var item = Assert.Single(ItemsAt(report, "token_url"));
        Assert.Equal("elsewhere", item.GetProperty("reason").GetString());
        NoValue(run, "weak in span", Weak, "q9z-secret-1");
        NoValue(json, "weak in span (json)", Weak, "q9z-secret-1");
    }

    // ---------------------------------------------------------------- marker targets (D2)

    [UnixFact(Unix)]
    public void MarkerTarget_Live()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("s1-value-Zq9", "ingest", "s1");
        Plant(f, Url);
        f.Write("a.yaml", MarkerFile);

        var dry = f.Run("--dry-run", "a.yaml");
        var run = f.Run("a.yaml");

        Assert.Contains("      would attach (if the value is the one typed at rule add) to s1 as field token_url\n", dry.Out);
        Assert.Equal(1, WouldAttachLines(dry.Out));
        Assert.Equal(0, run.Exit);
        Assert.Contains("      attached to s1 as field token_url\n", run.Out);
        Assert.True(Field(f, "s1", "token_url") == Url, "no field on s1");
        Assert.Equal(Label, Assert.Single(History(f, "s1", "token_url")).GetProperty("by").GetString());
        NoValue(dry, "marker live", "s1-value-Zq9");
        NoValue(run, "marker live (real)", "s1-value-Zq9");
    }

    [UnixFact(Unix)]
    public void MarkerTarget_Deleted()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("s1-value-Zq9", "ingest", "s1");
        f.Machine.Ok("", "delete", "s1");
        Plant(f, Url);
        f.Write("a.yaml", MarkerFile);

        var dry = f.Run("--dry-run", "a.yaml");
        var run = f.Run("a.yaml");

        Assert.Equal(0, WouldAttachLines(dry.Out));
        Assert.Contains(NoTarget, dry.Out);
        Assert.Contains(NoTarget, run.Out);
        Assert.DoesNotContain("kept in place as a setting", run.Out);
        NoValue(dry, "marker deleted", "s1-value-Zq9");
        NoValue(run, "marker deleted (real)", "s1-value-Zq9");
    }

    [UnixFact(Unix)]
    public void MarkerTarget_Absent()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        f.Write("a.yaml", MarkerFile);

        var dry = f.Run("--dry-run", "a.yaml");
        var run = f.Run("a.yaml");

        Assert.Equal(0, WouldAttachLines(dry.Out));
        Assert.Contains(NoTarget, dry.Out);
        // Suggestions keep Targets (D2): the absent marker still makes token_url a suggestion with its rule line.
        Assert.Contains($"    sudo tswap extract rule add attach-setting '{f.Root}/a.yaml#token_url@1'\n", dry.Out);
        Assert.Equal(0, run.Exit);
        Assert.Contains(NoTarget, run.Out);
        Assert.DoesNotContain("The vault changed while extract ran", run.Err);
        // Brief B5b (#557), item 1: not attached, so left in the file, not stored.
        Assert.DoesNotContain("a-token_url", Names(f));
        Assert.True(Text(f).EndsWith("\ntoken_url: " + Url + "\n", StringComparison.Ordinal), "token_url left the file");
        NoValue(dry, "marker absent");
        NoValue(run, "marker absent (real)");
    }

    [UnixFact(Unix)]
    public void MarkerTarget_Burned()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("s1-value-Zq9", "ingest", "s1");
        f.Machine.Ok("", "burn", "s1", "test");
        Plant(f, Url);
        f.Write("a.yaml", MarkerFile);

        var dry = f.Run("--dry-run", "a.yaml");
        var run = f.Run("a.yaml");

        Assert.Contains("      would attach (if the value is the one typed at rule add) to s1 as field token_url\n", dry.Out);
        Assert.Contains("      attached to s1 as field token_url\n", run.Out);
        Assert.True(Field(f, "s1", "token_url") == Url, "no field on s1");
        NoValue(dry, "marker burned", "s1-value-Zq9");
        NoValue(run, "marker burned (real)", "s1-value-Zq9");
    }

    [UnixFact(Unix)]
    public void MarkerTarget_Previous()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("s1-value-Zq9", "ingest", "s1");
        Plant(f, Url);
        f.Write("a.yaml", "token: \"\"  # tswap: s1:previous\ntoken_url: " + Url + "\n");

        var dry = f.Run("--dry-run", "a.yaml");
        var run = f.Run("a.yaml");

        Assert.Equal(0, WouldAttachLines(dry.Out));
        Assert.Contains(NoTarget, dry.Out);
        Assert.Contains(NoTarget, run.Out);
        Assert.True(Field(f, "s1", "token_url") is null, "field on s1");
        NoValue(dry, "marker previous", "s1-value-Zq9");
        NoValue(run, "marker previous (real)", "s1-value-Zq9");
    }

    // ---------------------------------------------------------------- one target per secret (D2)

    [UnixFact(Unix)]
    public void TwoSiblingsOneSecret()
    {
        using var f = new ScanFixture();
        Plant(f, "https://auth.example.com/t", "token_url@1");
        f.Write("a.yaml", "a_token: Zq9-same\nb_token: Zq9-same\ntoken_url: https://auth.example.com/t\n");

        var dry = f.Run("--dry-run", "a.yaml");
        var run = f.Run("a.yaml");

        Assert.Equal(1, WouldAttachLines(dry.Out));
        Assert.Contains("      would attach (if the value is the one typed at rule add) to a-a_token as field token_url\n", dry.Out);
        Assert.Equal(0, run.Exit);
        Assert.Single(run.Out.Split('\n'), l => l.StartsWith("      attached to ", StringComparison.Ordinal));
        Assert.DoesNotContain("another rule's value took that field first", run.Out);
        Assert.True(Field(f, "a-a_token", "token_url") == "https://auth.example.com/t", "no field");
        NoValue(dry, "two siblings", "Zq9-same", "https://auth.example.com/t");
        NoValue(run, "two siblings (real)", "Zq9-same", "https://auth.example.com/t");
    }

    // ---------------------------------------------------------------- the MAC (D1, D2)

    [UnixFact(Unix)]
    public void DryRun_NeverChecksMac()
    {
        using var f = new ScanFixture();
        Plant(f, "https://other.example.com/x");
        f.Write("a.yaml", Chart);

        var dry = f.Run("--dry-run", "a.yaml");

        Assert.Contains("      would attach (if the value is the one typed at rule add) to a-token as field token_url\n", dry.Out);
        Assert.DoesNotContain("value-changed", dry.Out);
        Assert.DoesNotContain("differs from the one typed at rule add", dry.Out);
        NoValue(dry, "dry run mac", "q9z-secret-1", "https://other.example.com/x");
    }

    [UnixFact(Unix)]
    public void RealRun_NoWouldAttach()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        f.Write("a.yaml", Chart);

        var run = f.Run("a.yaml");
        f.Write("a.yaml", Chart);
        var json = f.Run("--json", "a.yaml");

        Assert.Contains(AttachedLine, run.Out);
        Assert.Equal(0, WouldAttachLines(run.Out));
        Assert.DoesNotContain("would", run.Out);
        var items = ScanFixture.Items(JsonDocument.Parse(json.Out).RootElement);
        Assert.Contains(items, i => i.GetProperty("action").GetString() == "attached");
        Assert.True(items.All(i => i.GetProperty("action").GetString() != "would-attach"), "a would-attach item");
        NoValue(run, "no would attach", "q9z-secret-1");
        NoValue(json, "no would attach (json)", "q9z-secret-1");
    }

    /// <summary>
    /// #544: on one line, a setting that attaches to one secret and is kept off another has its note once, though a second
    /// setting on that line reverts (the first pass's notes were found again by line, not by item).
    /// </summary>
    [UnixFact(Unix)]
    public void OneLine_EachNoteOnce()
    {
        using var f = new ScanFixture();
        foreach (var (name, value) in new[] { ("kept-a", "q9z-secret-2"), ("kept-b", "q9z-secret-3") })
        {
            f.Machine.Ok(value, "ingest", name);
            f.Machine.Ok("", "field", "set", name, "token_url=https://old.example.com/x");
        }
        const string OtherId = "fedcba9876543210";
        const string OtherUrl = "https://login.example.org/token";
        f.Rules.WithFile($"{{\"attach_settings\": [{EntryJson(f, Url, "o.token_url@1", "a.json")}, {EntryJson(f, OtherUrl, "p.token_url@1", "a.json", OtherId)}]}}");
        f.Write("a.json", $"{{\"o\": {{\"token\": \"q9z-secret-1\", \"token_password\": \"q9z-secret-2\", \"token_url\": \"{Url}\"}}, "
            + $"\"p\": {{\"token\": \"q9z-secret-3\", \"token_url\": \"{OtherUrl}\"}}}}\n");

        var report = Json(f, "a.json");

        Assert.Single(ItemsAt(report, "o.token_url"), i => i.GetProperty("action").GetString() == "attached");
        Assert.Equal(["o.token_url kept-a", "p.token_url kept-b"], report.GetProperty("notes").EnumerateArray()
            .Where(n => n.GetProperty("code").GetString() == "field-kept")
            .Select(n => n.GetProperty("keyPath").GetString() + " " + n.GetProperty("name").GetString()).Order(StringComparer.Ordinal));
    }

    [UnixFact(Unix)]
    public void SteadyState()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        f.Write("a.yaml", Chart);
        Assert.Equal(0, f.Run("a.yaml").Exit);
        var bytes = File.ReadAllBytes(Path.Combine(f.Root, "a.yaml"));

        for (var i = 0; i < 2; i++)
        {
            var run = f.Run("a.yaml");

            Assert.Equal(0, run.Exit);
            Assert.Contains(AttachedLine, run.Out);
            Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(f.Root, "a.yaml")));
            Assert.True(Field(f, "a-token", "token_url") == Url, "the field changed");
            Assert.Equal(Label, Assert.Single(History(f, "a-token", "token_url")).GetProperty("by").GetString());
            NoValue(run, "steady state");
        }
    }

    [UnixFact(Unix)]
    public void NewTarget_SameValue()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        f.Write("a.yaml", Chart);
        Assert.Equal(0, f.Run("a.yaml").Exit);
        f.Write(Path.Combine("copy", "a.yaml"), Chart.Replace("q9z-secret-1", "q9z-secret-9", StringComparison.Ordinal));

        var dry = f.Run("--dry-run", Path.Combine("copy", "a.yaml"));
        var run = f.Run(Path.Combine("copy", "a.yaml"));

        Assert.Equal(0, WouldAttachLines(dry.Out));
        Assert.DoesNotContain("kept in place as a setting", run.Out);
        // Brief B5b (#557), item 1: no entry there, so the setting stays in the file, not stored.
        Assert.True(Text(f, Path.Combine("copy", "a.yaml")).EndsWith("\ntoken_url: " + Url + "\n", StringComparison.Ordinal), "token_url left the file");
        Assert.DoesNotContain(Names(f), n => n.EndsWith("token_url", StringComparison.Ordinal));
        NoValue(dry, "new target", "q9z-secret-9");
        NoValue(run, "new target (real)", "q9z-secret-9");
    }

    [UnixFact(Unix)]
    public void ChangedAtWrite()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        var path = f.Write("a.yaml", Chart);
        ExtractWrite.BeforeRereadForTests = _ => File.AppendAllText(path, "other: 1\n");

        var run = f.Run("a.yaml");
        ExtractWrite.BeforeRereadForTests = null;

        Assert.Equal(3, run.Exit);
        Assert.Contains("a.yaml: not rewritten (it changed while extract ran)\n", run.Out);
        Assert.Contains(AttachedLine, run.Out);
        Assert.True(Field(f, "a-token", "token_url") == Url, "the field wasn't committed");
        NoValue(run, "changed at write", "q9z-secret-1");
    }

    [UnixFact(Unix)]
    public void EntryRemoved_NextRunSuggestsTheSetting()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        var path = f.Write("a.yaml", Chart);
        Assert.Equal(0, f.Run("a.yaml").Exit);
        f.Rules.WithFile("{\"attach_settings\": []}");

        var run = f.Run("a.yaml");

        Assert.Equal(0, run.Exit);
        // Brief B5b (#557), item 1: without its entry the setting is suggested and stays in the file, not stored.
        Assert.True(run.Out.Contains("  a.yaml line 2: token_url@1 (url)\n", StringComparison.Ordinal), "no suggestion");
        Assert.True(File.ReadAllText(path).EndsWith("\ntoken_url: " + Url + "\n", StringComparison.Ordinal), "token_url left the file");
        Assert.DoesNotContain("a-token_url", Names(f));
        Assert.True(Field(f, "a-token", "token_url") == Url, "the earlier field changed");
        NoValue(run, "entry removed");
    }

    /// <summary>
    /// Row (a), adapted (named in the commit): a setting inside a Kubernetes Secret is never-suggest by its Kubernetes hit
    /// alone, so the setting sits in a second document of the file, beside its own token, while the first document's
    /// <c>data:</c> value decodes to text the setting holds. Row (b) is not built (controller ruling 2026-12-08).
    /// </summary>
    [UnixFact(Unix)]
    public void PlannedKeyText_NeverSuggest()
    {
        var data = Convert.ToBase64String(Encoding.UTF8.GetBytes("auth.example.com"));
        var text = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\ndata:\n  other: " + data + "\n---\n" +
            "token: q9z-secret-2\ntoken_url: " + Url + "\n";
        using var f = new ScanFixture();
        Plant(f, Url, "token_url@2");
        f.Write("a.yaml", text);

        var dry = f.Run("--dry-run", "a.yaml");
        var run = f.Run("--json", "a.yaml");

        Assert.Equal(0, WouldAttachLines(dry.Out));
        Assert.Contains("token_url: the attach rule for this location does nothing (the value there may be a secret;", dry.Out);
        Assert.DoesNotContain("sudo tswap extract rule add attach-setting", dry.Out);
        var report = JsonDocument.Parse(run.Out).RootElement;
        Assert.Contains(("attach-refused", "never-suggest"), Notes(report));
        Assert.Equal("converted", Assert.Single(ItemsAt(report, "token_url")).GetProperty("action").GetString());
        Assert.Null(Field(f, "a-doc2-token", "token_url"));
        NoValue(dry, "planned k8s-data text", "q9z-secret-2", data, "auth.example.com");
        NoValue(run, "planned k8s-data text (real)", "q9z-secret-2", data, "auth.example.com");
    }

    [UnixFact(Unix)]
    public void AttachedWithReason_Cleared()
    {
        // Brief B5b (#557), item 1: the ambiguous-number setting is a setting in the dry run (its would-attach item only).
        foreach (var (row, text, key, value, dryAction) in new[]
                 {
                     ("ambiguous-number", "token: q9z-secret-3\ntoken_ttl: 0123\n", "token_ttl", "0123", "would-attach"),
                     ("marker-text", "token: q9z-secret-4\ntoken_url: https://a.example  # tswap: x\n", "token_url", "https://a.example", "left-in-place"),
                 })
        {
            using var f = new ScanFixture();
            Plant(f, value, key + "@1");
            var path = f.Write("a.yaml", text);
            var dry = Json(f, "--dry-run", "a.yaml");
            Assert.True(ItemsAt(dry, key).Any(i => i.GetProperty("action").GetString() == dryAction), row + ": not " + dryAction + " in the dry run");

            ExtractScanResult? result = null;
            ExtractCommand.ResultObserverForTests = r => result = r;
            var run = f.Run("--json", "a.yaml");
            ExtractCommand.ResultObserverForTests = null;
            var report = JsonDocument.Parse(run.Out).RootElement;

            // The scan's own items (ExtractRealRunInvariantTests' rule): an attached item carries no reason.
            Assert.True(result!.Items.All(i => (i.Action is ItemAction.LeftInPlace) == (i.Reason is not null)), row + ": reason and action disagree in the scan");
            Assert.True(result.Items.Single(i => i.Action is ItemAction.Attached).Reason is null, row + ": the attached item keeps a reason");
            var item = Assert.Single(ItemsAt(report, key));
            Assert.True(item.GetProperty("action").GetString() == "attached", row + ": not attached");
            Assert.True(!item.TryGetProperty("reason", out var r) || r.ValueKind is JsonValueKind.Null, row + ": a reason");
            foreach (var i in ScanFixture.Items(report))
                Assert.True((i.GetProperty("action").GetString() == "left-in-place")
                    == (i.TryGetProperty("reason", out var x) && x.ValueKind is not JsonValueKind.Null), row + ": reason and action disagree");
            Assert.True(File.ReadAllText(path).Contains(text.Split('\n')[1] + "\n", StringComparison.Ordinal), row + ": span changed");
            Assert.True(Field(f, "a-token", key) == value, row + ": no field");
            NoValue(run, row, "q9z-secret-3", "q9z-secret-4");
        }
    }

    /// <summary>
    /// D5.11's elsewhere-only case: an entry at a location whose suspicious value begins a stored value that runs into the
    /// next token, so an elsewhere item replaces the suspicious one. A suspicious item has no K hit with no exclusion (D6's
    /// table converts any K hit), so the reason is not-a-setting-key before and after the plan (ruling, named in the
    /// commit); the verdict re-points to the elsewhere item without an exception, in both runs.
    /// </summary>
    [UnixFact(Unix)]
    public void ElsewhereReplaced_Verdict()
    {
        const string Value = "aB3dE6gH9jK2mN5pQ8rS";
        const string Held = Value + "  # zz-tail-42";
        foreach (var real in new[] { false, true })
        {
            using var f = new ScanFixture();
            f.Machine.Ok(Held, "ingest", "held");
            Plant(f, Value, "note@1");
            f.Write("a.yaml", "token: q9z-secret-5\nnote: " + Value + "  # zz-tail-42\n");

            var run = real ? f.Run("--json", "a.yaml") : f.Run("--dry-run", "--json", "a.yaml");
            var report = JsonDocument.Parse(run.Out).RootElement;

            var row = real ? "real" : "dry";
            Assert.True(Notes(report).Contains(("attach-refused", "not-a-setting-key")), row + ": no note");
            Assert.True(ItemsAt(report, "note").Single().GetProperty("reason").GetString() == "elsewhere", row + ": no elsewhere item");
            Assert.DoesNotContain("internal error", run.Err);
            if (real)
                Assert.True(Field(f, "a-token", "note") is null, "field written");
            NoValue(run, "elsewhere replaced " + row, Held, Value, "q9z-secret-5");
        }
    }

    [WindowsFact("the operator rules file is POSIX: Windows has none, so nothing attaches")]
    public void Windows_NoAttach()
    {
        using var f = new ScanFixture { Platform = ProcessHardening.Platform.Windows };
        f.Write("a.yaml", Chart);

        var run = f.Run("a.yaml");

        Assert.Equal(0, run.Exit);
        // Brief B5b (#557), item 1: token_url is a setting: suggested (its line, then the operator-rules note in place of a
        // rule line), left in the file, not stored; only token is converted.
        Assert.True(run.Out.Contains("  a.yaml line 2: token_url@1 (url)\n    (operator rules aren't applied here: not supported on Windows)\n",
            StringComparison.Ordinal), "no suggestion with the operator-rules note");
        Assert.True(run.Out.Contains("  \u2713 line 1  token -> a-token (new)\n", StringComparison.Ordinal), "token not converted");
        Assert.True(!run.Out.Contains("line 2  token_url", StringComparison.Ordinal), "token_url has an item line");
        Assert.True(Names(f).SequenceEqual(["a-token"]), "the vault holds another record");
        Assert.Null(Field(f, "a-token", "token_url"));
        Assert.True(Text(f).EndsWith("\ntoken_url: " + Url + "\n", StringComparison.Ordinal), "token_url left the file");
        NoValue(run, "windows", "q9z-secret-1", Url);
    }
}
