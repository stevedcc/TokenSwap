using System.Text.Json;
using TswapCli;
using Xunit;
using static TswapTests.Extract.AttachRunTests;

namespace TswapTests.Extract;

/// <summary>Brief B3b (#171), Task 4: the summary clause and the --json members (D7).</summary>
[Collection(StaticSeamCollection.Name)]
public sealed class AttachReportTests
{
    private const string Id2 = "fedcba9876543210";

    private static string SummaryOf(string stdout) => stdout.Split('\n').Single(l => l.StartsWith("Summary", StringComparison.Ordinal));

    [UnixFact(Unix)]
    public void Summary_Attached()
    {
        using (var f = new ScanFixture())
        {
            Plant(f, Url);
            f.Write("a.yaml", Chart);

            var run = f.Run("a.yaml");

            Assert.Equal("Summary: 1 converted (1 new, 0 same value as earlier in this run), 1 kept as settings, 0 plaintext secrets left in place " +
                "(0 not stored), 0 suspicious values not stored, 0 files not read, 0 other files not read (extract reads YAML and JSON only).",
                SummaryOf(run.Out));
        }
        using (var f = new ScanFixture())
        {
            f.Machine.Ok("q9z-secret-1", "ingest", "a-token");
            Plant(f, Url);
            f.Write("a.yaml", "token: q9z-secret-1\ntoken_url: " + Url + "\npassword: Zq9-pw-77\n");

            var run = f.Run("a.yaml");

            Assert.Equal("Summary: 2 converted (1 new, 0 same value as earlier in this run, 1 already in the vault), 1 kept as settings, " +
                "0 plaintext secrets left in place (0 not stored), 0 suspicious values not stored, 0 files not read, 0 other files not read " +
                "(extract reads YAML and JSON only).", SummaryOf(run.Out));
        }
    }

    [Fact]
    public void Summary_NoClauseWithoutAttach()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);

        var run = f.Run("a.yaml");

        // Brief B5b (#557), item 1: Chart's token_url is a setting, not stored and in no count.
        Assert.Equal("Summary: 1 converted (1 new, 0 same value as earlier in this run), 0 plaintext secrets left in place (0 not stored), " +
            "0 suspicious values not stored, 0 files not read, 0 other files not read (extract reads YAML and JSON only).", SummaryOf(run.Out));
    }

    [UnixFact(Unix)]
    public void Json_Attached()
    {
        using var f = new ScanFixture();
        Plant(f, "300", "token_ttl@1");
        f.Write("a.yaml", "a_password: Zq9-x2\nb_token: Zq9-y2\ntoken_ttl: 300\n");

        var run = f.Run("--json", "a.yaml");
        var items = ItemsAt(JsonDocument.Parse(run.Out).RootElement, "token_ttl");

        Assert.Equal(2, items.Count);
        Assert.All(items, i => Assert.Equal("attached", i.GetProperty("action").GetString()));
        Assert.Equal(["a-a_password", "a-b_token"], items.Select(i => i.GetProperty("name").GetString()).Order());
        Assert.All(items, i => Assert.Equal("token_ttl", i.GetProperty("field").GetString()));
        foreach (var member in new[] { "reused", "cause", "reason" })
            Assert.All(items, i => Assert.False(i.TryGetProperty(member, out _), member));
        NoValue(run, "json attached", "Zq9-x2", "Zq9-y2");
    }

    [UnixFact(Unix)]
    public void Json_Notes()
    {
        // field-kept with a label and value-changed.
        using (var f = new ScanFixture())
        {
            f.Machine.Ok("q9z-secret-1", "ingest", "a-token");
            f.Machine.Ok("", "field", "set", "a-token", "token_url=https://old.example.com/x", "--by", "ops");
            f.Rules.WithFile($"{{\"attach_settings\": [{EntryJson(f, Url)}, {EntryJson(f, "301", "token_ttl@1", id: Id2)}]}}");
            f.Write("a.yaml", Chart + "token_ttl: 300\n");

            var run = f.Run("--json", "a.yaml");
            var notes = JsonDocument.Parse(run.Out).RootElement.GetProperty("notes").EnumerateArray().ToList();

            var kept = Assert.Single(notes, n => n.GetProperty("code").GetString() == "field-kept");
            Assert.Equal("token_url", kept.GetProperty("field").GetString());
            Assert.Equal("ops", kept.GetProperty("label").GetString());
            Assert.Equal("a-token", kept.GetProperty("name").GetString());
            Assert.False(kept.TryGetProperty("reason", out _));
            var changed = Assert.Single(notes, n => n.GetProperty("code").GetString() == "attach-refused");
            Assert.Equal("value-changed", changed.GetProperty("reason").GetString());
            Assert.False(changed.TryGetProperty("field", out _));
            NoValue(run, "json notes", "q9z-secret-1", "https://old.example.com/x");
        }
        // field-kept without a label (a delete marker), field-name-collision and field-skipped-cap.
        using (var f = new ScanFixture())
        {
            f.Machine.Ok("q9z-secret-1", "ingest", "a-token");
            f.Machine.Ok("", "field", "set", "a-token", "token_url=https://old.example.com/x");
            f.Machine.Ok("", "field", "unset", "a-token", "token_url");
            Plant(f, Url);
            f.Write("a.yaml", Chart);

            var run = f.Run("--json", "a.yaml");
            var kept = Assert.Single(JsonDocument.Parse(run.Out).RootElement.GetProperty("notes").EnumerateArray(),
                n => n.GetProperty("code").GetString() == "field-kept");

            Assert.False(kept.TryGetProperty("label", out _));
            Assert.Equal("token_url", kept.GetProperty("field").GetString());
            NoValue(run, "json delete marker", "q9z-secret-1", "https://old.example.com/x");
        }
        using (var f = new ScanFixture())
        {
            f.Rules.WithFile($"{{\"attach_settings\": [{EntryJson(f, "https://a.example/x", "a.token_url@1")}, " +
                $"{EntryJson(f, "https://b.example/y", "b.token_url@1", id: Id2)}]}}");
            f.Write("a.yaml", "a:\n  token: Zq9-same2\n  token_url: https://a.example/x\nb:\n  token: Zq9-same2\n  token_url: https://b.example/y\n");

            var run = f.Run("--json", "a.yaml");
            var note = Assert.Single(JsonDocument.Parse(run.Out).RootElement.GetProperty("notes").EnumerateArray(),
                n => n.GetProperty("code").GetString() == "field-name-collision");

            Assert.Equal("token_url", note.GetProperty("field").GetString());
            Assert.False(note.TryGetProperty("label", out _));
            Assert.False(note.TryGetProperty("reason", out _));
            NoValue(run, "json collision", "Zq9-same2", "https://a.example/x", "https://b.example/y");
        }
        using (var f = new ScanFixture())
        {
            f.Machine.Ok("q9z-secret-1", "ingest", "a-token");
            f.Machine.Ok("", ["field", "set", "a-token", .. Enumerable.Range(0, 63).Select(i => $"f{i:D2}=v")]);
            Plant(f, Url);
            f.Write("a.yaml", "token: 'q9z-secret-1'\ntoken_url: " + Url + "\n");

            var run = f.Run("--json", "a.yaml");
            var note = Assert.Single(JsonDocument.Parse(run.Out).RootElement.GetProperty("notes").EnumerateArray(),
                n => n.GetProperty("code").GetString() == "field-skipped-cap");

            Assert.Equal("token_url", note.GetProperty("field").GetString());
            Assert.False(note.TryGetProperty("reason", out _));
            NoValue(run, "json cap", "q9z-secret-1");
        }
    }

    [Fact]
    public void Templates_Listed()
    {
        foreach (var a in new[] { "plaintext secret", "plaintext secrets" })
            foreach (var b in new[] { "suspicious value", "suspicious values" })
                foreach (var c in new[] { "file", "files" })
                    foreach (var d in new[] { "file", "files" })
                        foreach (var e in new[] { "", ReportTemplates.VaultClause })
                        {
                            Assert.Contains(string.Format(ReportTemplates.Summary, a, b, c, d, e), ReportTemplates.Lines);
                            Assert.Contains(string.Format(ReportTemplates.RealSummary, a, b, c, d, e, ""), ReportTemplates.Lines);
                            Assert.Contains(string.Format(ReportTemplates.RealSummary, a, b, c, d, e, ReportTemplates.AttachedClause), ReportTemplates.Lines);
                        }
        var templates = ReportTemplates.Lines.Select(TemplateForm.Template).ToHashSet();
        Assert.Contains(TemplateForm.Template(string.Format(ReportTemplates.RealSummary, "plaintext secrets", "suspicious values", "files", "files",
            "", ReportTemplates.AttachedClause)), templates);
        Assert.Equal(", <n> kept as settings", ReportTemplates.AttachedClause);
    }
}
