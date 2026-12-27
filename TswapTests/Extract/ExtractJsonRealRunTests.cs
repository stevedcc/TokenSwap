using System.Text;
using System.Text.Json;
using SecretLocator;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B4b (#171), Task 3: the real run on JSON (D3, D8, D9): the vault write and the file writes exactly as B3a does
/// YAML, the bytes outside the replaced tokens kept, the JSON family's other names not read, the report's lines and the
/// two JSON advices. Every row asserts that no output holds a value (I4). Fixtures are written as bytes; whole texts are
/// compared with <c>Assert.True(equal, row)</c>, never printed.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExtractJsonRealRunTests : IDisposable
{
    public void Dispose()
    {
        ExtractWrite.WriterForTests = null;
        ExtractWrite.BeforeOpenForTests = null;
        ExtractWrite.BeforeRereadForTests = null;
        ExtractWrite.WriteObserverForTests = null;
        ExtractCommand.FileFactsForTests = null;
        ExtractCommand.ResultObserverForTests = null;
        ExtractInputs.BufferObserverForTests = null;
        ReportTemplates.RenderFaultForTests = null;
        DirectoryOwnerMatcher.ReplaceCallsForTests = null;
    }

    private static readonly string Ghp = DetectionTests.Ghp;

    private static string Write(ScanFixture f, string relative, string text) => WriteBytes(f, relative, Encoding.UTF8.GetBytes(text));

    private static string WriteBytes(ScanFixture f, string relative, byte[] bytes)
    {
        var path = Path.Combine(f.Root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static int Records(ScanFixture f) => f.Machine.RecordFiles.Length;

    private static JsonElement Report(string stdout) => JsonDocument.Parse(stdout).RootElement.Clone();

    private static List<(string Action, string? Reason)> Items(JsonElement report) =>
        [.. ScanFixture.Items(report).Select(i => (i.GetProperty("action").GetString()!, i.TryGetProperty("reason", out var r) ? r.GetString() : null))];

    /// <summary>I4 over a run's stdout and stderr (the --json report is a run's stdout too): each value and its forms.</summary>
    private static void NoValue((int Exit, string Out, string Err) run, string row, params string[] values) =>
        ExtractVaultTests.NoValue(run, row, [.. values.SelectMany(v => Redaction.Variants(v))]);

    /// <summary>The scalars of a JSON text (type and value) equal, in order; comments' text equal when asked.</summary>
    private static bool SameScalars(byte[] original, string filled, bool comments = false)
    {
        var before = JsonScalarReader.Read(original);
        var after = JsonScalarReader.Read(Encoding.UTF8.GetBytes(filled));
        if (before.Failure is not null || after.Failure is not null || before.Scalars.Count != after.Scalars.Count)
            return false;
        for (var i = 0; i < before.Scalars.Count; i++)
            if (before.Scalars[i].JsonType != after.Scalars[i].JsonType || before.Scalars[i].Value != after.Scalars[i].Value)
                return false;
        return !comments || before.Comments.Select(c => c.Text).SequenceEqual(after.Comments.Select(c => c.Text), StringComparer.Ordinal);
    }

    // ---- the rows' fixtures ----

    /// <summary>A K string, a V value, a C URL, a number under pin, a nested object, an array under password, an escaped string, a comment.</summary>
    private static readonly string App =
        "{\n  // the app's settings\n  \"db\": {\"password\": \"hunter2-Zq9\", \"token\": \"esc\\u0040Zq9-value\"},\n" +
        $"  \"api_key\": \"{Ghp}\",\n  \"alerts\": \"https://ntfy.sh/our-team-Zq9\",\n  \"pin\": 98761234,\n" +
        "  \"password\": [\"arr-Zq9-one\", \"arr-Zq9-two\"],\n  \"replicas\": 3\n}\n";

    /// <summary>App's values, decoded, as the vault stores them.</summary>
    private static readonly string[] AppValues =
        ["hunter2-Zq9", "esc@Zq9-value", Ghp, "https://ntfy.sh/our-team-Zq9", "98761234", "arr-Zq9-one", "arr-Zq9-two"];

    private const string BytesExact = "\uFEFF// head\r\n{\r\n\t\"password\": \"Zq9-exact\", /* c */\r\n  \"list\": [1,],\r\n}\r\n";

    private const string Report5 =
        "{\n  \"password\": \"Zq9-report-new\",\n  \"token\": \"Zq9-report-new\",\n  \"x\": 1,\n  \"secret\": \"Zq9-report-old\"\n}\n";

    // Brief B5g (#557), item 1: a number that isn't all digits and is 8 characters or longer (5432 would be a held repeat).
    private const string MoveOutJson = "{\n  \"existing_port\": 5.4321e+10,\n  \"existing_host\": \"5.4321e+10\"\n}\n";

    // ---- the rows ----

    [Fact]
    public void Converts_AndFillsBack()
    {
        using var f = new ScanFixture();
        var path = Write(f, Path.Combine("config", "app.json"), App);
        var original = File.ReadAllBytes(path);

        var run = f.Run(Path.Combine("config", "app.json"));

        Assert.Equal(0, run.Exit);
        var written = File.ReadAllText(path);
        foreach (var v in AppValues.SelectMany(v => Redaction.Variants(v)).Append("esc\\u0040Zq9-value"))
            Assert.True(!written.Contains(v, StringComparison.Ordinal), "a form of a value is left in the file");
        Assert.True(SameScalars(original, f.Machine.Ok("", "apply", path)), "the fill doesn't give the original scalars");
        Assert.Contains("  \u2713 line 3  db.password -> app-db-password (new)\n", run.Out);
        NoValue(run, "converts", AppValues);
    }

    [Fact]
    public void Rerun_IsIdempotent()
    {
        using var f = new ScanFixture();
        var path = Write(f, "app.json", App);
        Assert.Equal(0, f.Run("app.json").Exit);
        var bytes = File.ReadAllBytes(path);
        var records = Records(f);
        var consumers = f.Machine.Ok("", "field", "show", "app-db-password");

        var again = f.Run("app.json");

        Assert.Equal(0, again.Exit);
        Assert.True(bytes.AsSpan().SequenceEqual(File.ReadAllBytes(path)), "rerun: bytes changed");
        Assert.Equal(records, Records(f));
        Assert.True(consumers == f.Machine.Ok("", "field", "show", "app-db-password"), "rerun: consumers changed");
        NoValue(again, "rerun", AppValues);
    }

    [Fact]
    public void Rerun_AfterACopy()
    {
        using var f = new ScanFixture();
        var path = Write(f, "app.json", App);
        Assert.Equal(0, f.Run("app.json").Exit);
        var markers = File.ReadAllBytes(path);
        Write(f, "app.json", App);

        var (exit, stdout, stderr) = f.Run("--json", "app.json");

        Assert.Equal(0, exit);
        var converted = ScanFixture.Items(Report(stdout)).Where(i => i.GetProperty("action").GetString() == "converted").ToList();
        Assert.NotEmpty(converted);
        Assert.All(converted, i => Assert.Equal("vault", i.GetProperty("reused").GetString()));
        Assert.True(markers.AsSpan().SequenceEqual(File.ReadAllBytes(path)), "after a copy: other bytes than the first run's");
        NoValue((exit, stdout, stderr), "after a copy", AppValues);
    }

    [Fact]
    public void Bytes_Exact()
    {
        using var f = new ScanFixture();
        var path = Write(f, "app.jsonc", BytesExact);

        var run = f.Run("app.jsonc");

        Assert.Equal(0, run.Exit);
        var expected = Encoding.UTF8.GetBytes(BytesExact.Replace("\"Zq9-exact\"", "\"# tswap: app-password:json\"", StringComparison.Ordinal));
        Assert.Equal([0xEF, 0xBB, 0xBF], expected[..3]);
        Assert.True(expected.AsSpan().SequenceEqual(File.ReadAllBytes(path)), "bytes exact: only the token replaced");
        NoValue(run, "bytes exact", "Zq9-exact");
    }

    [Fact]
    public void MixedFolder()
    {
        using var f = new ScanFixture();
        var yaml = Write(f, "a.yaml", "password: Zq9-mixed-value\n");
        var json = Write(f, "b.json", "{\"password\": \"Zq9-mixed-value\"}");

        var run = f.Run(".");

        Assert.Equal(0, run.Exit);
        Assert.True(File.ReadAllText(yaml) == "password: \"\"  # tswap: a-password:plain\n", "mixed: a.yaml converted");
        Assert.True(File.ReadAllText(json) == "{\"password\": \"# tswap: a-password:json\"}", "mixed: b.json converted");
        var fields = JsonDocument.Parse(f.Machine.Ok("", "field", "show", "a-password", "--json")).RootElement;
        var lines = fields.GetProperty("consumers").GetString()!.Split('\n');
        Assert.Equal(2, lines.Length);
        Assert.True(lines[0].EndsWith("/a.yaml#password", StringComparison.Ordinal) && lines[1].EndsWith("/b.json#password", StringComparison.Ordinal),
            "mixed: consumers lines in file order");
        NoValue(run, "mixed", "Zq9-mixed-value");
    }

    [Fact]
    public void Apply_AfterExtract_Jsonc()
    {
        using var f = new ScanFixture();
        var path = Write(f, "app.jsonc", BytesExact);
        Assert.Equal(0, f.Run("app.jsonc").Exit);

        var filled = f.Machine.Ok("", "apply", path);

        Assert.True(SameScalars(Encoding.UTF8.GetBytes(BytesExact), filled, comments: true), "apply after extract: scalars or comments differ");
    }

    [Fact]
    public void ChangedDuringRun_Json()
    {
        using var f = new ScanFixture();
        var path = Write(f, "b.json", "{\"password\": \"Zq9-changed\"}");
        ExtractWrite.BeforeRereadForTests = _ => File.AppendAllText(path, " ");

        var run = f.Run("b.json");
        ExtractWrite.BeforeRereadForTests = null;
        var (_, stdout, _) = f.Run("--dry-run", "--json", "b.json");

        Assert.Equal(3, run.Exit);
        Assert.Contains("b.json: not rewritten (it changed while extract ran)\n", run.Out);
        Assert.True(File.ReadAllText(path) == "{\"password\": \"Zq9-changed\"} ", "changed: the file as the other writer left it");
        Assert.Contains("b-password", f.Machine.Ok("", "names"));
        Assert.Equal("vault", ScanFixture.Items(Report(stdout)).Single().GetProperty("reused").GetString());
        NoValue(run, "changed", "Zq9-changed");
    }

    [Fact]
    public void JsonFamily_NotRead()
    {
        using var f = new ScanFixture();
        string[] others = ["a.json5", "a.jsonl", "a.ndjson"];
        foreach (var name in others)
            Write(f, name, "{\"password\": \"Zq9-family\"}\n");
        var json = Write(f, "b.json", "{\"password\": \"Zq9-family-b\"}");

        var (exit, stdout, stderr) = f.Run(["--json", .. others, "b.json"]);

        Assert.Equal(2, exit);
        var files = Report(stdout).GetProperty("files").EnumerateArray().ToList();
        foreach (var name in others)
        {
            var file = files.Single(x => x.GetProperty("path").GetString()!.EndsWith(name, StringComparison.Ordinal));
            Assert.Equal(InputReasons.ConfigLike, file.GetProperty("reason").GetString());
            Assert.True(File.ReadAllText(Path.Combine(f.Root, name)) == "{\"password\": \"Zq9-family\"}\n", name + ": bytes changed");
        }
        Assert.True(File.ReadAllText(json) == "{\"password\": \"# tswap: b-password:json\"}", "b.json converted");
        NoValue((exit, stdout, stderr), "json family", "Zq9-family", "Zq9-family-b");
    }

    [Fact]
    public void Utf16_NotRead()
    {
        using var f = new ScanFixture();
        var bytes = new UnicodeEncoding(false, true).GetPreamble().Concat(Encoding.Unicode.GetBytes("{\"password\": \"Zq9-utf16\"}")).ToArray();
        Assert.Equal([0xFF, 0xFE], bytes[..2]);
        var path = WriteBytes(f, "b.json", bytes);

        var (exit, stdout, stderr) = f.Run("--json", "b.json");

        Assert.Equal(2, exit);
        Assert.Equal(InputReasons.NotUtf8, Report(stdout).GetProperty("files")[0].GetProperty("reason").GetString());
        Assert.True(bytes.AsSpan().SequenceEqual(File.ReadAllBytes(path)), "utf-16: bytes changed");
        NoValue((exit, stdout, stderr), "utf-16", "Zq9-utf16");
    }

    [Fact]
    public void JsonLinesInDotJson()
    {
        using var f = new ScanFixture();
        var path = Write(f, "b.json", "{\"a\":1}\n{\"b\":2}\n");

        var (exit, stdout, _) = f.Run("--json", "b.json");

        Assert.Equal(2, exit);
        Assert.Equal("parse-error", Report(stdout).GetProperty("files")[0].GetProperty("reason").GetString());
        Assert.True(File.ReadAllText(path) == "{\"a\":1}\n{\"b\":2}\n", "json lines: bytes changed");
    }

    [Fact]
    public void UpperCaseExtension()
    {
        using var f = new ScanFixture();
        var path = Write(f, "App.JSON", "{\"password\": \"Zq9-upper\"}");

        var run = f.Run("App.JSON");

        Assert.Equal(0, run.Exit);
        Assert.True(File.ReadAllText(path) == "{\"password\": \"# tswap: app-password:json\"}", "App.JSON converted");
        NoValue(run, "upper case", "Zq9-upper");
    }

    /// <summary>Each row's input (DryRun_SameExit and NoValueInOutput): its files, its vault setup, and its values.</summary>
    private sealed record Row(string Name, (string Path, byte[] Bytes)[] Files, Action<ScanFixture>? Setup, string[] Values);

    private static IEnumerable<Row> Rows()
    {
        static (string, byte[]) T(string path, string text) => (path, Encoding.UTF8.GetBytes(text));
        yield return new("converts", [T("app.json", App)], null, AppValues);
        yield return new("bytes exact", [T("app.jsonc", BytesExact)], null, ["Zq9-exact"]);
        yield return new("mixed", [T("a.yaml", "password: Zq9-mixed-value\n"), T("b.json", "{\"password\": \"Zq9-mixed-value\"}")], null, ["Zq9-mixed-value"]);
        yield return new("json family", [T("a.json5", "{\"password\": \"Zq9-family\"}\n"), T("a.jsonl", "{\"password\": \"Zq9-family\"}\n"),
            T("a.ndjson", "{\"password\": \"Zq9-family\"}\n"), T("b.json", "{\"password\": \"Zq9-family-b\"}")], null, ["Zq9-family", "Zq9-family-b"]);
        yield return new("utf-16", [("b.json", [0xFF, 0xFE, .. Encoding.Unicode.GetBytes("{\"password\": \"Zq9-utf16\"}")])], null, ["Zq9-utf16"]);
        yield return new("json lines", [T("b.json", "{\"password\":\"Zq9-lines\"}\n{\"b\":2}\n")], null, ["Zq9-lines"]);
        yield return new("upper case", [T("App.JSON", "{\"password\": \"Zq9-upper\"}")], null, ["Zq9-upper"]);
        yield return new("report", [T("b.json", Report5)], f => f.Machine.Ok("Zq9-report-old", "ingest", "old-secret"), ["Zq9-report-new", "Zq9-report-old"]);
        yield return new("move out", [T("b.json", MoveOutJson)], f => f.Machine.Ok("5.4321e+10", "ingest", "db-port"), ["5.4321e+10"]);
        yield return new("k8s decoded", [T("s.json", "{\"kind\": \"Secret\", \"data\": {\"k\": \"aHVudGVyMg==\"}}")], null, ["aHVudGVyMg==", "hunter2"]);
        yield return new("k8s as written", [T("s.json", "{\"kind\": \"Secret\", \"data\": {\"k\": \"AP8=\"}}")], null, ["AP8="]);
        // Brief B3b (#171), JSON: the attach rows (the entry planted off Windows; there each row is a plain conversion).
        yield return new("attaches json", [T("app.json", AttachJson)], f => PlantEntry(f, "auth.token_url@1", AttachRunTests.Url),
            ["q9z-secret-1", AttachRunTests.Url]);
        yield return new("value changed json", [T("app.json", AttachJson)], f => PlantEntry(f, "auth.token_url@1", "https://auth.example.com/other"),
            ["q9z-secret-1", AttachRunTests.Url, "https://auth.example.com/other"]);
        yield return new("marker target json", [T("app.json", MarkerJson)], f =>
        {
            f.Machine.Ok("s1-value-Zq9", "ingest", "s1");
            PlantEntry(f, "auth.token_url@1", "https://auth.example.com/t");
        }, ["s1-value-Zq9", "https://auth.example.com/t"]);
        yield return new("attached number json", [T("app.json", NumberJson)], f => PlantEntry(f, "db.password_pool_size@1", "12"), ["Zq9-db-1"]);
        yield return new("escaped string json", [T("app.json", EscapedJson)], f => PlantEntry(f, "auth.token_url@1", AttachRunTests.Url),
            ["q9z-secret-1", AttachRunTests.Url]);
    }

    // ---- Brief B3b (#171): attach on JSON ----

    private const string AttachJson = "{\"auth\": {\"token\": \"q9z-secret-1\", \"token_url\": \"https://auth.example.com/oauth/token\"}}";
    private const string MarkerJson = "{\"auth\": {\"token\": \"# tswap: s1:json\", \"token_url\": \"https://auth.example.com/t\"}}";
    private const string NumberJson = "{\"db\": {\"password\": \"Zq9-db-1\", \"password_pool_size\": 12}}";
    private const string EscapedJson = "{\"auth\": {\"token\": \"q9z-secret-1\", \"token_url\": \"https:\\/\\/auth.example.com\\/oauth\\/token\"}}";

    /// <summary>Plants one entry at app.json's key part, its MAC over <paramref name="value"/> (off Windows only).</summary>
    private static void PlantEntry(ScanFixture f, string keyPart, string value)
    {
        if (!OperatingSystem.IsWindows())
            AttachRunTests.Plant(f, value, keyPart, "app.json");
    }

    [UnixFact(AttachRunTests.Unix)]
    public void Attaches_Json()
    {
        using var f = new ScanFixture();
        PlantEntry(f, "auth.token_url@1", AttachRunTests.Url);
        var path = Write(f, "app.json", AttachJson);

        var run = f.Run("app.json");

        Assert.Equal(0, run.Exit);
        Assert.Contains("  \u2713 line 1  auth.token_url: kept in place as a setting (an operator rule; not stored)\n      attached to app-auth-token as field token_url\n", run.Out);
        Assert.True(File.ReadAllText(path).EndsWith("\"token_url\": \"https://auth.example.com/oauth/token\"}}", StringComparison.Ordinal), "the value's bytes changed");
        Assert.True(AttachRunTests.Field(f, "app-auth-token", "token_url") == AttachRunTests.Url, "no field");
        Assert.Equal(AttachRunTests.Label, Assert.Single(AttachRunTests.History(f, "app-auth-token", "token_url")).GetProperty("by").GetString());
        NoValue(run, "attaches json", "q9z-secret-1", AttachRunTests.Url);
    }

    [UnixFact(AttachRunTests.Unix)]
    public void ValueChanged_Json()
    {
        using var f = new ScanFixture();
        PlantEntry(f, "auth.token_url@1", "https://auth.example.com/other");
        var path = Write(f, "app.json", AttachJson);

        var run = f.Run("--json", "app.json");
        var report = Report(run.Out);

        Assert.Contains(("attach-refused", "value-changed"), AttachRunTests.Notes(report));
        // Brief B5b (#557), item 1: value-changed leaves the setting in the file, not stored.
        Assert.Empty(AttachRunTests.ItemsAt(report, "auth.token_url"));
        Assert.DoesNotContain("app-auth-token_url", AttachRunTests.Names(f));
        Assert.Contains(AttachRunTests.Url, File.ReadAllText(path));
        Assert.Null(AttachRunTests.Field(f, "app-auth-token", "token_url"));
        NoValue(run, "value changed json", "q9z-secret-1", AttachRunTests.Url);
    }

    [UnixFact(AttachRunTests.Unix)]
    public void MarkerTarget_Json()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("s1-value-Zq9", "ingest", "s1");
        PlantEntry(f, "auth.token_url@1", "https://auth.example.com/t");
        Write(f, "app.json", MarkerJson);

        var run = f.Run("app.json");

        Assert.Equal(0, run.Exit);
        Assert.Contains("      attached to s1 as field token_url\n", run.Out);
        Assert.True(AttachRunTests.Field(f, "s1", "token_url") == "https://auth.example.com/t", "no field on s1");
        NoValue(run, "marker target json", "s1-value-Zq9", "https://auth.example.com/t");
    }

    [UnixFact(AttachRunTests.Unix)]
    public void AttachedNumber_Json()
    {
        using var f = new ScanFixture();
        PlantEntry(f, "db.password_pool_size@1", "12");
        var path = Write(f, "app.json", NumberJson);

        var run = f.Run("app.json");

        Assert.Equal(0, run.Exit);
        Assert.Contains("  \u2713 line 1  db.password_pool_size: kept in place as a setting (an operator rule; not stored)\n      attached to app-db-password as field password_pool_size\n", run.Out);
        Assert.True(File.ReadAllText(path).EndsWith("\"password_pool_size\": 12}}", StringComparison.Ordinal), "the number's bytes changed");
        Assert.True(AttachRunTests.Field(f, "app-db-password", "password_pool_size") == "12", "no field");
        NoValue(run, "attached number json", "Zq9-db-1");
    }

    [UnixFact(AttachRunTests.Unix)]
    public void EscapedString_Json()
    {
        using var f = new ScanFixture();
        PlantEntry(f, "auth.token_url@1", AttachRunTests.Url);
        var path = WriteBytes(f, "app.json", Encoding.UTF8.GetBytes(EscapedJson));

        var run = f.Run("app.json");

        Assert.Equal(0, run.Exit);
        Assert.Contains("kept in place as a setting", run.Out);
        Assert.True(File.ReadAllText(path).EndsWith("\"token_url\": \"https:\\/\\/auth.example.com\\/oauth\\/token\"}}", StringComparison.Ordinal), "the escaped bytes changed");
        Assert.True(AttachRunTests.Field(f, "app-auth-token", "token_url") == AttachRunTests.Url, "the field doesn't hold the decoded value");
        NoValue(run, "escaped string json", "q9z-secret-1", AttachRunTests.Url);
    }

    /// <summary>
    /// D5.10 on JSON, in the input shape of ElsewhereJsonTests.CrossTokenHit: a stored value that begins inside the attached
    /// string and runs into the next member. Not in Rows(): its dry run converts the setting (the span is then handled, exit 0).
    /// </summary>
    [UnixFact(AttachRunTests.Unix)]
    public void ElsewhereInAttachedSpan_Drops_Json()
    {
        const string Stored = "oauth/token\", \"zz-note";
        const string Text = "{\"auth\": {\"token\": \"q9z-secret-1\", \"token_url\": \"https://auth.example.com/oauth/token\", \"zz-note\": 1}}";
        using var f = new ScanFixture();
        f.Machine.Ok(Stored, "ingest", "cross");
        PlantEntry(f, "auth.token_url@1", AttachRunTests.Url);
        var path = Write(f, "app.json", Text);

        var run = f.Run("--json", "app.json");
        var report = Report(run.Out);

        Assert.Equal(3, run.Exit);
        Assert.Null(AttachRunTests.Field(f, "app-auth-token", "token_url"));
        Assert.True(ScanFixture.Items(report).All(i => i.GetProperty("action").GetString() != "attached"), "an attachment in --json");
        var item = Assert.Single(AttachRunTests.ItemsAt(report, "auth.token_url"));
        Assert.Equal("elsewhere", item.GetProperty("reason").GetString());
        Assert.Equal("cross", item.GetProperty("name").GetString());
        Assert.Contains("\"token_url\": \"https://auth.example.com/oauth/token\", \"zz-note\": 1}}", File.ReadAllText(path));
        NoValue(run, "elsewhere json", "q9z-secret-1", Stored);
    }

    private static string[] Paths(Row row) => [.. row.Files.Select(x => x.Path)];

    private static ScanFixture Fixture(Row row)
    {
        var f = new ScanFixture();
        row.Setup?.Invoke(f);
        foreach (var (path, bytes) in row.Files)
            WriteBytes(f, path, bytes);
        return f;
    }

    [Fact]
    public void DryRun_SameExit()
    {
        foreach (var row in Rows())
        {
            using var f = Fixture(row);
            var dry = f.Run(["--dry-run", .. Paths(row)]);
            foreach (var (path, bytes) in row.Files)
                Assert.True(bytes.AsSpan().SequenceEqual(File.ReadAllBytes(Path.Combine(f.Root, path))), $"{row.Name}: the dry run wrote {path}");
            var real = f.Run(Paths(row));
            Assert.True(dry.Exit == real.Exit, $"{row.Name}: dry run exit {dry.Exit}, real run {real.Exit}");
        }
    }

    [Fact]
    public void NoValueInOutput()
    {
        foreach (var row in Rows())
        {
            using (var f = Fixture(row))
            {
                NoValue(f.Run(["--dry-run", .. Paths(row)]), row.Name + " (dry run)", row.Values);
                NoValue(f.Run(["--dry-run", "--json", .. Paths(row)]), row.Name + " (dry run, json)", row.Values);
                NoValue(f.Run(Paths(row)), row.Name + " (real run)", row.Values);
            }
            using (var f = Fixture(row))
                NoValue(f.Run(["--json", .. Paths(row)]), row.Name + " (real run, json)", row.Values);
        }
    }

    [Fact]
    public void Json_Report()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-report-old", "ingest", "old-secret");
        Write(f, "b.json", Report5);

        var (exit, stdout, stderr) = f.Run("--json", "b.json");

        Assert.Equal(0, exit);
        var report = Report(stdout);
        Assert.False(report.GetProperty("dryRun").GetBoolean());
        var items = ScanFixture.Items(report).Select(i => (i.GetProperty("line").GetInt32(), i.GetProperty("action").GetString(), i.GetProperty("reused").GetString())).ToList();
        Assert.Equal([(2, "converted", "new"), (3, "converted", "run"), (5, "converted", "vault")], items);
        NoValue((exit, stdout, stderr), "json report", "Zq9-report-new", "Zq9-report-old");
    }

    [Fact]
    public void JsonNumber_MoveOutAdvice()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("5.4321e+10", "ingest", "db-port");
        Write(f, "b.json", MoveOutJson);

        var run = f.Run("b.json");
        var report = Report(f.Run("--dry-run", "--json", "b.json").Out);

        Assert.Equal(3, run.Exit);
        Assert.Equal([("left-in-place", ItemReasons.ExcludedShape), ("left-in-place", ItemReasons.ExcludedShape)], Items(report));
        var lines = run.Out.Split('\n');
        var number = lines.Single(l => l.Contains("line 2  existing_port -> db-port:", StringComparison.Ordinal));
        var text = lines.Single(l => l.Contains("line 3  existing_host -> db-port:", StringComparison.Ordinal));
        Assert.EndsWith(ReportTemplates.MoveOut, number);
        Assert.DoesNotContain("# tswap:", number);
        Assert.Contains("Edit that value to a marker by hand (\"existing_host\": \"# tswap: db-port:json\") or move it out", text);
        Assert.True(File.ReadAllText(Path.Combine(f.Root, "b.json")) == MoveOutJson, "move out: nothing written");
        NoValue(run, "move out", "5.4321e+10");
    }

    [Fact]
    public void K8sDecoded_Json()
    {
        using var f = new ScanFixture();
        Write(f, "s.json", "{\"kind\": \"Secret\", \"data\": {\"k\": \"aHVudGVyMg==\"}}");

        var run = f.Run("s.json");

        Assert.Equal(3, run.Exit);
        var line = run.Out.Split('\n').Single(l => l.Contains("data.k -> ", StringComparison.Ordinal));
        Assert.EndsWith(ReportTemplates.K8sDecodedJson, line);
        Assert.Contains("\"# tswap: NAME:json\"", line);
        Assert.Contains("stringData", line);
        Assert.DoesNotContain("\"\"  # tswap:", line);
        Assert.True(f.Machine.Get("s-data-k") == "hunter2", "k8s-data: the decoded value stored");
        NoValue(run, "k8s decoded", "aHVudGVyMg==", "hunter2");
    }

    [Fact]
    public void K8sAsWritten_Json()
    {
        using var f = new ScanFixture();
        Write(f, "s.json", "{\"kind\": \"Secret\", \"data\": {\"k\": \"AP8=\"}}");

        var run = f.Run("s.json");

        Assert.Equal(3, run.Exit);
        var line = run.Out.Split('\n').Single(l => l.Contains("data.k -> ", StringComparison.Ordinal));
        Assert.EndsWith(ReportTemplates.K8sAsWritten, line);
        Assert.DoesNotContain("# tswap:", line);
        Assert.True(f.Machine.Get("s-data-k") == "AP8=", "k8s-data: stored as written");
        NoValue(run, "k8s as written", "AP8=");
    }
}
