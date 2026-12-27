using System.Text.Json;
using SecretLocator;
using TswapCli;
using TswapCore;
using TswapCore.Agent;
using TswapCore.Extract;
using TswapCore.Fields;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5c Task 3 (#557 finding 3), D3: a Compose list entry <c>NAME=value</c> under <c>environment</c> or
/// <c>build.args</c> is judged as its mapping form, unless kept whole (its name may be a value, or splitting would drop
/// a V hit). Every value is a marker; output is checked with <c>Assert.True</c>, never compared with Assert.Equal.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class EnvEntriesTests
{
    private const string Pw = "B5C-VAL-0d1e2f30";
    private const string Random24 = "Zq9Kx2Hs7Wm4Pt8Rv3Ny6Bc5";
    private const string Stored = "Zq9Sec123";

    internal sealed record Scan((int Exit, string Out, string Err) Json, (int Exit, string Out, string Err) Text, JsonElement Report)
    {
        public List<JsonElement> Items => ScanFixture.Items(Report);
        public List<JsonElement> Settings => [.. Report.GetProperty("possiblySettings").EnumerateArray()];

        /// <summary>Each item's (action, reason, key path), then each suggested setting's key path: nothing that holds a value.</summary>
        public List<string> Outcomes() =>
        [
            .. Items.Select(i => $"{S(i, "action")}|{S(i, "reason")}|{S(i, "keyPath")}"),
            .. Settings.Select(s => $"setting|{S(s, "keyPath")}"),
        ];

        public JsonElement At(int line) => Items.Single(i => i.GetProperty("line").GetInt32() == line);
    }

    internal static string? S(JsonElement e, string property) =>
        e.TryGetProperty(property, out var p) && p.ValueKind is JsonValueKind.String ? p.GetString() : null;

    /// <summary>A dry run of <paramref name="yaml"/>, --json and text, each checked for every value in <paramref name="values"/>.</summary>
    internal static Scan DryRun(ScanFixture f, string yaml, string row, params string[] values)
    {
        f.Write("docker-compose.yml", yaml);
        var json = f.Run("--dry-run", "--json", "docker-compose.yml");
        var text = f.Run("--dry-run", "docker-compose.yml");
        foreach (var run in new[] { json, text })
            ExtractVaultTests.NoValue(run, row, values);
        return new Scan(json, text, JsonDocument.Parse(json.Out).RootElement.Clone());
    }

    private static string Block(string entry) => $"services:\n  app:\n    environment:\n      - {entry}\n";

    private static string Flow(string entry) => $"services:\n  app:\n    environment: [\"{entry}\"]\n";

    private static string Mapping(string key, string value) => $"services:\n  app:\n    environment:\n      {key}: {value}\n";

    // ---------------------------------------------------------------- the parity table

    public static TheoryData<string, string, string, string?> Parity => new()
    {
        // row, name, value, operator rules file (null: none)
        { "secret", "DB_PASSWORD", Pw, null },
        { "_FILE", "POSTGRES_PASSWORD_FILE", "/run/secrets/db", null },
        { "${VAR}", "API_TOKEN", "${TOKEN}", null },
        { "random", "SECRET_KEY_BASE", Random24, null },
        { "non-secret", "MODE", "batch", null },
        { "empty", "EMPTY_PASSWORD", "", null },
        { "dotted", "spring.datasource.password", Pw, null },
        { "operator key word", "ACME_WIDGET", Pw, "{\"key_words\": [\"widget\"]}" },
        { "operator exclude key", "DB_PASSWORD", Pw, "{\"exclude_keys\": [\"password\"]}" },
        { "rule 2: whole-entry entropy only", "SERVICE_NAME", "web-app-v2", null },
        { "rule 2: the split value's own entropy", "SERVICE_NAME", Random24, null },
    };

    [Theory]
    [MemberData(nameof(Parity))]
    public void Parity_BlockFlowAndMapping(string row, string name, string value, string? rules)
    {
        var outcomes = new List<List<string>>();
        foreach (var yaml in new[] { Block($"{name}={value}"), Flow($"{name}={value}"), Mapping(name, value) })
        {
            using var f = new ScanFixture();
            if (rules is not null)
                f.Rules.WithFile(rules);
            outcomes.Add(DryRun(f, yaml, row, Pw, Random24).Outcomes());
        }
        Assert.True(outcomes[0].SequenceEqual(outcomes[2]), row + ": the block entry is judged as the mapping form");
        Assert.True(outcomes[1].SequenceEqual(outcomes[2]), row + ": the flow entry is judged as the mapping form");
        var path = "services.app.environment." + name.Replace(".", "\\.");
        Assert.True(outcomes[2].All(o => o.EndsWith("|" + path, StringComparison.Ordinal)), row + ": the key path ends in .NAME");
    }

    [Theory]
    [InlineData("secret", "DB_PASSWORD", "converted||services.app.environment.DB_PASSWORD")]
    [InlineData("dotted", "spring.datasource.password", "converted||services.app.environment.spring\\.datasource\\.password")]
    [InlineData("random", "SECRET_KEY_BASE", "converted||services.app.environment.SECRET_KEY_BASE")]
    public void Parity_TheConvertedRows(string row, string name, string expected)
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Block($"{name}={(row == "random" ? Random24 : Pw)}"), row, Pw, Random24);
        Assert.True(scan.Outcomes().SequenceEqual([expected]), row + ": converted with the mapping form's key path");
        Assert.True(!S(Assert.Single(scan.Items), "name")!.EndsWith("-0", StringComparison.Ordinal), row + ": the name doesn't end in a positional -0");
    }

    [Theory]
    [InlineData("rule 2: whole-entry entropy only", "SERVICE_NAME=web-app-v2", "")]
    [InlineData("rule 2: the split value's own entropy", "SERVICE_NAME=" + Random24, "suspicious||services.app.environment.SERVICE_NAME")]
    [InlineData("${VAR}", "API_TOKEN=${TOKEN}", "")]
    public void RuleTwo_FixedExpectations(string row, string entry, string expected)
    {
        using var f = new ScanFixture();
        var outcomes = DryRun(f, Block(entry), row, Random24).Outcomes();
        Assert.True(string.Join(";", outcomes) == expected, row);
    }

    /// <summary>A flow entry that isn't last on its line stays flow (one edit per line); the last one is converted.</summary>
    [Fact]
    public void Flow_NotLastOnItsLine_StaysFlow()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, $"services:\n  app:\n    environment: [\"DB_PASSWORD={Pw}\", \"API_TOKEN={Random24}\"]\n", "flow", Pw, Random24);
        Assert.True(scan.Outcomes().SequenceEqual([
            "left-in-place|flow|services.app.environment.DB_PASSWORD",
            "converted||services.app.environment.API_TOKEN",
        ]), "the first entry stays flow, the last is converted");
    }

    // ---------------------------------------------------------------- after B5b: settings and K-only silencers

    [Theory]
    [InlineData("PASSWORD_EXPIRES", "3600")]
    [InlineData("TOKEN_URL", "https://auth.example.com/token")]
    public void Setting_EqualsTheMappingForm(string name, string value)
    {
        var outcomes = new List<List<string>>();
        foreach (var yaml in new[]
                 {
                     $"services:\n  app:\n    environment:\n      - TOKEN={Pw}\n      - {name}={value}\n",
                     $"services:\n  app:\n    environment:\n      TOKEN: {Pw}\n      {name}: {value}\n",
                 })
        {
            using var f = new ScanFixture();
            outcomes.Add(DryRun(f, yaml, name, Pw).Outcomes());
        }
        Assert.True(outcomes[0].SequenceEqual(outcomes[1]), name + ": as the mapping form");
        Assert.True(outcomes[1].Contains("setting|services.app.environment." + name), name + ": a setting");
    }

    [Theory]
    [InlineData("DB_PASSWORD", "changeme")]
    [InlineData("AUTH", "none")]
    public void KOnlySilencers_EqualTheMappingForm(string name, string value)
    {
        foreach (var yaml in new[] { Block($"{name}={value}"), Mapping(name, value) })
        {
            using var f = new ScanFixture();
            Assert.True(DryRun(f, yaml, name).Outcomes().Count == 0, name + ": silent");
        }
    }

    // ---------------------------------------------------------------- kept whole, rule 2: a V hit on a non-K name

    [Theory]
    [InlineData("ACCOUNT_KEY=hunter2key")]
    [InlineData("ACCOUNTKEY=hunter2key")]
    [InlineData("SIG=hunter2sig")]
    [InlineData("KEY=abcdefghijklmnopqrstuv")]
    public void AVHitOnANonKName_IsKeptWhole(string entry)
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, Block(entry), entry, entry[(entry.IndexOf('=') + 1)..]);
        Assert.True(scan.Outcomes().SequenceEqual(["left-in-place|position|services.app.environment[0]"]), entry + ": as at cbcc4e2");
    }

    // ---------------------------------------------------------------- kept whole, rule 1: a name that may be a value

    /// <summary>
    /// Each row's action and reason as at cbcc4e2 (probed there: a dry run of the same fixture on <c>git archive cbcc4e2</c>,
    /// exit 3, 3 and 2), since the entry is judged whole as it was then.
    /// </summary>
    public static TheoryData<string, string, string, string?> ValueShapedNames => new()
    {
        { "ghp", DetectionTests.Ghp + "_TOKEN", "left-in-place", "position" },
        { "akia", "AKIA" + "ZQ9X2HS7WM4PT8RV" + "_PASSWORD", "left-in-place", "position" },
        { "mixed", "aB3dE6gH9jK2mN5pQ8rS", "suspicious", null },
    };

    [Theory]
    [MemberData(nameof(ValueShapedNames))]
    public void ANameThatMayBeAValue_IsKeptWhole_AndNeverPrinted(string row, string name, string action, string? reason)
    {
        var entry = name + "=other";
        using var f = new ScanFixture();
        var scan = DryRun(f, Block(entry), row, name, entry);
        var item = Assert.Single(scan.Items);
        Assert.True(S(item, "keyPath") == "services.app.environment[0]", row + ": the key path ends in an index");
        Assert.True(S(item, "action") == action && S(item, "reason") == reason, row + ": the whole entry's outcome, as at cbcc4e2");
        Assert.True(scan.Json.Exit == (action == "suspicious" ? 2 : 3) && scan.Text.Exit == scan.Json.Exit, row + ": the exit code, as at cbcc4e2");
        Assert.True(S(item, "name") is not { } secretName || !secretName.Contains(name, StringComparison.OrdinalIgnoreCase), row + ": no name in the secret's name");
    }

    // ---------------------------------------------------------------- a stored or planned value inside an env name

    private static void Seed(ScanFixture f, string value) => f.Machine.Ok(value, "ingest", "seeded");

    [Fact]
    public void AStoredValueInAName_IsLeftInPlace()
    {
        using var f = new ScanFixture();
        Seed(f, Stored);
        var scan = DryRun(f, Block($"{Stored}_PASSWORD=other"), "stored", Stored);
        var item = Assert.Single(scan.Items);
        Assert.True(S(item, "action") == "left-in-place" && S(item, "reason") == "position", "left in place, position");
        Assert.True(scan.Json.Exit == 3 && scan.Text.Exit == 3, "exit 3");
        Assert.True(scan.Report.GetProperty("summary").GetProperty("converted").GetInt32() == 0, "nothing converted");
    }

    [Fact]
    public void APlannedValueInAName_IsLeftInPlace()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, "services:\n  app:\n    environment:\n      - OTHER_TOKEN=Zq9\n      - Zq9_PASSWORD=other\n", "planned", "Zq9", "Zq9_PASSWORD");
        Assert.True(S(scan.At(4), "action") == "converted", "the planned entry is converted");
        Assert.True(scan.Items.Count(i => i.GetProperty("line").GetInt32() == 5) == 1, "one item for the second entry");
        Assert.True(S(scan.At(5), "action") == "left-in-place" && S(scan.At(5), "reason") == "position", "left in place, position");
        Assert.True(scan.Json.Exit == 3 && scan.Text.Exit == 3, "exit 3");
    }

    [Fact]
    public void AStoredValueInAMappingKey_IsExit3_TheParityTwin()
    {
        using var f = new ScanFixture();
        Seed(f, Stored);
        var scan = DryRun(f, Mapping($"{Stored}_PASSWORD", "other"), "mapping twin", Stored);
        Assert.True(scan.Json.Exit == 3 && scan.Text.Exit == 3, "exit 3");
    }

    [Fact]
    public void TheFReJudge_DoesNotUndoIt()
    {
        using var f = new ScanFixture();
        Seed(f, Stored);
        var scan = DryRun(f, $"services:\n  app:\n    environment:\n      - {Stored}_PASSWORD=shared\n      - OTHER_PASSWORD=shared\n", "F", Stored);
        Assert.True(S(scan.At(4), "action") == "left-in-place" && S(scan.At(4), "reason") == "position", "left in place, position");
        Assert.True(scan.Json.Exit == 3 && scan.Text.Exit == 3, "exit 3");
    }

    [Fact]
    public void OnlyConvertedEntries_AreDemoted()
    {
        using var f = new ScanFixture();
        Seed(f, Stored);
        var scan = DryRun(f, Block($"{Stored}_MODE=other"), "not converted", Stored);
        Assert.True(scan.Items.Any(i => S(i, "reason") == ItemReasons.Elsewhere), "an elsewhere item");
        Assert.True(scan.Json.Exit == 3, "exit 3");
        var recorder = new List<string>();
        using (FakeVaultWriter.Arm(w => new RecordingWriter(w, recorder)))
        {
            var real = f.Run("docker-compose.yml");
            ExtractVaultTests.NoValue(real, "real run", Stored);
        }
        Assert.True(!recorder.Contains("other"), "'other' is not stored");
    }

    [Fact]
    public void ASettingShapedName_IsLeftInPlaceAfterDemotion()
    {
        using var f = new ScanFixture();
        Seed(f, Stored);
        var yaml = $"services:\n  app:\n    environment:\n      - TOKEN={Pw}\n      - {Stored}_TOKEN_URL=https://auth.example.com/token\n";
        var scan = DryRun(f, yaml, "setting-shaped name", Stored, Pw);
        Assert.True(S(scan.At(5), "action") == "left-in-place" && S(scan.At(5), "reason") == "position", "left in place, position");
        Assert.True(scan.Json.Exit == 3 && scan.Text.Exit == 3, "exit 3");
        var real = f.Run("docker-compose.yml");
        ExtractVaultTests.NoValue(real, "real run", Stored, Pw);
        var lines = File.ReadAllText(Path.Combine(f.Root, "docker-compose.yml")).Split('\n');
        Assert.True(lines[4] == $"      - {Stored}_TOKEN_URL=https://auth.example.com/token", "the entry is not rewritten");
    }

    // ---------------------------------------------------------------- not entries

    [Theory]
    [InlineData("no =", "services:\n  app:\n    environment:\n      - DB_PASSWORD\n")]
    [InlineData("an option", "services:\n  app:\n    environment:\n      - --password=x\n")]
    [InlineData("under command", "services:\n  app:\n    command:\n      - DB_PASSWORD=hunter2pw\n")]
    [InlineData("a literal block", "services:\n  app:\n    environment:\n      - |\n        DB_PASSWORD=hunter2pw\n")]
    [InlineData("anchored block entry", "services:\n  app:\n    environment:\n      - &a DB_PASSWORD=hunter2pw\n")]
    [InlineData("anchored flow entry", "services:\n  app:\n    environment: [&a \"DB_PASSWORD=hunter2pw\"]\n")]
    [InlineData("tagged flow entry", "services:\n  app:\n    environment: [!!str \"DB_PASSWORD=hunter2pw\"]\n")]
    [InlineData("an escape in the name", "services:\n  app:\n    environment:\n      - \"DB\\x5FPASSWORD=hunter2pw\"\n")]
    [InlineData("an escaped =", "services:\n  app:\n    environment:\n      - \"DB_PASSWORD\\x3Dhunter2pw\"\n")]
    public void NotEntries_KeepTodaysJudgement(string row, string yaml)
    {
        var read = YamlScalarReader.Read(yaml);
        Assert.True(read.Failure is null, row + ": reads");
        foreach (var s in read.Scalars.Where(s => !s.IsKey))
        {
            var context = new ScalarContext(InputFormat.Yaml, false, yaml);
            var (scalar, judgement) = EnvEntries.Judge(s, context, ExtractRules.BuiltIn);
            Assert.True(ReferenceEquals(scalar, s), row + ": not split");
            Assert.True(judgement == Detection.Judge(s, context, ExtractRules.BuiltIn), row + ": today's judgement");
        }
    }

    // ---------------------------------------------------------------- duplicates, build args, flow InsertAt, spans

    [Fact]
    public void Duplicates_OnOneKeyPath()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, $"services:\n  app:\n    environment:\n      - DB_PASSWORD={Pw}\n      - DB_PASSWORD={Random24}\n", "duplicates", Pw, Random24);
        Assert.True(scan.Items.Select(i => (S(i, "keyPath"), i.GetProperty("duplicate").GetInt32()))
            .SequenceEqual([("services.app.environment.DB_PASSWORD", 1), ("services.app.environment.DB_PASSWORD", 2)]), "duplicates 1 and 2");
    }

    [Theory]
    [InlineData("services:\n  app:\n    build: { args: [ \"NPM_TOKEN=" + Pw + "\" ] }\n")]
    [InlineData("services:\n  app:\n    build:\n      args:\n        - NPM_TOKEN=" + Pw + "\n")]
    public void BuildArgs_Qualify(string yaml)
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, yaml, "build args", Pw);
        Assert.True(scan.Outcomes().SequenceEqual(["converted||services.app.build.args.NPM_TOKEN"]), "converted");
    }

    private static (ScannedScalar Split, string Text) SplitOf(string yaml)
    {
        var read = YamlScalarReader.Read(yaml);
        var s = read.Scalars.Single(s => !s.IsKey && s.Value is { } v && v.StartsWith("A_PASSWORD=", StringComparison.Ordinal));
        var (split, _) = EnvEntries.Judge(s, new ScalarContext(InputFormat.Yaml, false, yaml), ExtractRules.BuiltIn);
        Assert.NotNull(split.Env);
        return (split, yaml);
    }

    [Theory]
    [InlineData("environment: [\"A_PASSWORD=v\"]  # note [x]\n", "]")]
    [InlineData("environment: [\n  \"A_PASSWORD=v\"\n]\n", "")]
    [InlineData("environment: [ \"A_PASSWORD=v\" , ]\n", " , ]")]
    public void Flow_InsertAt(string yaml, string keptAfterTheQuote)
    {
        var (split, text) = SplitOf(yaml);
        Assert.Equal(ScalarPosition.EnvEntry, split.Position);
        Assert.Equal(keptAfterTheQuote, text[split.End..split.Env!.InsertAt!.Value]);
    }

    [Theory]
    [InlineData("environment:\n  - A_PASSWORD=v1\n", ScannedStyle.Plain)]
    [InlineData("environment:\n  - 'A_PASSWORD=v1'\n", ScannedStyle.SingleQuoted)]
    [InlineData("environment:\n  - \"A_PASSWORD=v1\"\n", ScannedStyle.DoubleQuoted)]
    public void Span_IsTheRawValuePart(string yaml, ScannedStyle style)
    {
        var (split, text) = SplitOf(yaml);
        Assert.Equal(style, split.Style);
        Assert.Equal("v1", text[split.Env!.ValueStart..split.Env.ValueEnd]);
        if (style is not ScannedStyle.Plain)
            Assert.Equal(text[split.Start], text[split.Env.ValueEnd]);
        Assert.Equal(split.End, split.Env.InsertAt);
        Assert.Equal(ScalarPosition.EnvEntry, split.Position);
    }

    // ---------------------------------------------------------------- advice and elsewhere

    [Fact]
    public void Advice_ForASplitEntryLeftInPlace_IsMoveItOut()
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, $"services:\n  app:\n    environment: [\"DB_PASSWORD={Pw}\", MODE=batch]\n", "advice", Pw);
        Assert.True(S(Assert.Single(scan.Items), "reason") == "flow", "left in place, flow");
        Assert.True(scan.Text.Out.Contains(ReportTemplates.MoveOut, StringComparison.Ordinal), "the move-it-out advice");
        Assert.True(!scan.Text.Out.Contains("Edit that value to a marker by hand", StringComparison.Ordinal), "no mapping-style edit is advised");
        Assert.True(!scan.Text.Out.Contains("DB_PASSWORD: \"\"", StringComparison.Ordinal), "never NAME: \"\"  # tswap: ...");
    }

    [Fact]
    public void Elsewhere_OnASuspiciousSplitEntry_IsOneItem()
    {
        using var f = new ScanFixture();
        // Brief B5f (#557), item A: only a secret-like value's repeats are listed; the vault's value is one.
        f.Machine.Ok(Pw, "ingest", "db-password");
        var yaml = $"services:\n  app:\n    environment:\n      - DB_PASSWORD={Pw}\n      - SERVICE_NAME={Random24}{Pw}\n";
        var scan = DryRun(f, yaml, "elsewhere", Pw, Random24);
        var line5 = scan.Items.Where(i => i.GetProperty("line").GetInt32() == 5).ToList();
        Assert.True(line5.Count == 1, "one item for the entry");
        Assert.True(S(line5[0], "reason") == ItemReasons.Elsewhere, "the elsewhere one");
        Assert.True(S(line5[0], "keyPath") == "services.app.environment[1]", "its index path");
    }

    // ---------------------------------------------------------------- attach

    private const string ListForm = "services:\n  app:\n    environment:\n      - DB_PASSWORD=hunter2pw\n";

    [Fact]
    public void ScalarAt_FindsNothingAtTheSplitPath()
    {
        var read = YamlScalarReader.Read(ListForm);
        var entry = new InputEntry("/x/docker-compose.yml", "docker-compose.yml", null, null, false, null, null, null, InputFormat.Yaml, read, ListForm);
        var file = new ScannedFile(entry, OutputRedaction.Path("docker-compose.yml"), "unchanged");
        var part = AttachEntry.ParseKeyPart("services.app.environment.DB_PASSWORD@1");
        Assert.NotNull(part);
        Assert.Null(SettingShapes.ScalarAt(file, part));
    }

    [LinuxFact]
    public void RuleAdd_AtTheSplitPath_IsRefusedAsNotInTheFile()
    {
        using var f = new AddFixture();
        f.Write("docker-compose.yml", ListForm);
        var location = f.Location("docker-compose.yml", "services.app.environment.DB_PASSWORD@1");
        var run = f.Add(location);
        Assert.True(run.Exit == 1, "refused");
        Assert.True(run.Err.Contains(AttachLocationRead.CantAttach(location, ReportTemplates.LocationRefusalTexts["not-in-file"]), StringComparison.Ordinal),
            "not in the file");
        Assert.True(f.Terminal.Reads.Count == 0, "before any prompt");
    }

    /// <summary>
    /// Brief B5c Task 7: B5b suggests a split env entry as a setting, but attach doesn't support env-entry locations, so
    /// the suggestion carries the no-rule note and no <c>rule add</c> line (which <c>AttachEntry</c> would refuse). Review
    /// GLM M6 = MiMo M1: on every host, for each platform the scan is told it runs on (<see cref="ScanFixture.Platform"/>):
    /// Linux gets the no-rule note (<c>SettingShapes.cs:239</c>); earlier arms of the note win elsewhere: Windows has no
    /// operator rules (<c>DetectionRulesFile.cs:228-229</c>, <c>Unsupported</c>), so the not-applied note (<c>:236-237</c>),
    /// and macOS the macOS note (<c>:238</c>). None has a rule line.
    /// </summary>
    [Theory]
    [InlineData(ProcessHardening.Platform.Linux, ReportTemplates.NoRuleNote)]
    [InlineData(ProcessHardening.Platform.Windows, "(operator rules aren't applied here: not supported on Windows)")]
    [InlineData(ProcessHardening.Platform.MacOs, ReportTemplates.MacOsNote)]
    public void AnEnvEntrySetting_HasTheNoRuleNote_AndNoRuleLine(ProcessHardening.Platform platform, string note)
    {
        const string url = "https://auth.example.com/token";
        using var f = new ScanFixture { Platform = platform };
        var row = $"env setting ({platform})";
        var s = DryRun(f, $"services:\n  app:\n    environment:\n      - TOKEN={Pw}\n      - TOKEN_URL={url}\n", row, Pw, url);
        var setting = Assert.Single(s.Settings);
        Assert.True(setting.GetProperty("line").GetInt32() == 5, row + ": the setting's line");
        Assert.True(setting.GetProperty("rule").ValueKind is JsonValueKind.Null, row + ": a rule");
        Assert.True(S(setting, "ruleNote") == note, row + ": the note");
        foreach (var run in new[] { s.Json, s.Text })
            Assert.True(!run.Out.Contains("tswap extract rule add", StringComparison.Ordinal) && !run.Err.Contains("tswap extract rule add", StringComparison.Ordinal),
                row + ": a rule add line");
        Assert.True(s.Text.Out.Contains("    " + note + "\n", StringComparison.Ordinal), row + ": the text's note");
    }

    /// <summary>Records each value set (never printed).</summary>
    private sealed class RecordingWriter(IExtractVaultWriter inner, List<string> values) : IExtractVaultWriter
    {
        public SecretInfo? Find(string name) => inner.Find(name);
        public RecordMetadata? Record(string name) => inner.Record(name);
        public FieldSet? Fields(string name) => inner.Fields(name);

        public void SetValue(string name, string value, DateTime created, IReadOnlyList<FieldEdit> fields, FieldWho who)
        {
            values.Add(value);
            inner.SetValue(name, value, created, fields, who);
        }

        public void SetFields(string name, IReadOnlyList<FieldEdit> edits, FieldWho who) => inner.SetFields(name, edits, who);
        public void Commit() => inner.Commit();
        public void Dispose() => inner.Dispose();
    }
}
