using System.Text.Json;
using TswapCore.Markers;
using Xunit;

namespace TswapTests.Markers;

/// <summary>Brief T73 Task 5 (#171): check reads the marker vocabulary (D8), through the command on a test vault.</summary>
public sealed class CheckMarkerWordTests : IDisposable
{
    private readonly FleetMachine _m = new("check-words", SimulatedYubiKeyService.WithKeys(RecordVaultTestSupport.SerialA));

    public CheckMarkerWordTests()
    {
        RecordVaultTestSupport.InitRecordVault(_m);
        _m.Ok("1234", "ingest", "pin");
    }

    public void Dispose() => _m.Dispose();

    private const string JsonProblem = "A JSON file's marker carries ':json'.";
    private const string JsonInOther = "':json' marks a JSON file's marker.";

    private (int Exit, string Text, int JsonExit, JsonElement Entry, int Entries) Check(string file, string content)
    {
        var path = _m.PathOf(file);
        File.WriteAllText(path, content);
        var text = _m.Run("", "check", path);
        var json = _m.Run("", "check", path, "--json");
        using var doc = JsonDocument.Parse(json.Out);
        var results = doc.RootElement.GetProperty("results");
        // check writes Environment.NewLine; the expected lines use "\n" (as FieldCommandTests' Lf does).
        return (text.Exit, text.Out.ReplaceLineEndings("\n"), json.Exit, results.EnumerateArray().First().Clone(), results.GetArrayLength());
    }

    private static string? Prop(JsonElement e, string name) => e.TryGetProperty(name, out var p) ? p.GetString() : null;

    [Fact]
    public void Plain_Ok()
    {
        var r = Check("a.yaml", "k: \"\"  # tswap: pin:plain\n");
        Assert.Contains("  ✓ pin:plain (line 1)\n", r.Text);
        Assert.Equal((0, 0), (r.Exit, r.JsonExit));
        Assert.Equal(("pin", "ok", "plain", null), (Prop(r.Entry, "name"), Prop(r.Entry, "status"), Prop(r.Entry, "words"), Prop(r.Entry, "problem")));
        Assert.Equal(1, r.Entry.GetProperty("line").GetInt32());
    }

    [Fact]
    public void PreviousSingle_Ok()
    {
        _m.Ok("5678", "ingest", "--rotate", "pin");
        var r = Check("a.yaml", "k: \"\"  # tswap: pin:previous:single\n");
        Assert.Contains("  ✓ pin:previous:single (line 1)\n", r.Text);
        Assert.Equal((0, 0), (r.Exit, r.JsonExit));
        Assert.Equal(("pin:previous", "single"), (Prop(r.Entry, "name"), Prop(r.Entry, "words")));
    }

    [Fact]
    public void Bogus_BadMarker()
    {
        var r = Check("a.yaml", "k: \"\"  # tswap: pin:bogus\n");
        Assert.Contains($"  ✗ (line 1) — BAD MARKER: {MarkerSyntax.UnknownPartReason}\n", r.Text);
        Assert.Equal((1, 1), (r.Exit, r.JsonExit));
        Assert.Equal(("", "bad-marker", MarkerSyntax.UnknownPartReason, null),
            (Prop(r.Entry, "name"), Prop(r.Entry, "status"), Prop(r.Entry, "problem"), Prop(r.Entry, "words")));
    }

    [Fact]
    public void Dotted_OneEntry()
    {
        var r = Check("a.yaml", "k: \"\"  # tswap: db.username\n");
        Assert.Contains("  ✗ (line 1) — BAD MARKER: Fields aren't substituted.\n", r.Text);
        Assert.Equal((1, 1, 1), (r.Exit, r.JsonExit, r.Entries));
        Assert.Equal("bad-marker", Prop(r.Entry, "status"));
    }

    [Fact]
    public void JsonWord_InYaml()
    {
        var r = Check("a.yaml", "k: \"\"  # tswap: pin:json\n");
        Assert.Contains($"  ✗ (line 1) — BAD MARKER: {JsonInOther}\n", r.Text);
        Assert.Equal((1, "bad-marker"), (r.JsonExit, Prop(r.Entry, "status")));
    }

    [Fact]
    public void Json_Wordless()
    {
        var r = Check("a.json", "{\"k\": \"# tswap: pin\"}");
        Assert.Contains($"  ✗ (line 1) — BAD MARKER: {JsonProblem}\n", r.Text);
        Assert.Equal((1, "bad-marker"), (r.JsonExit, Prop(r.Entry, "status")));
    }

    [Fact]
    public void Json_UpperCaseName_Ok()
    {
        var r = Check("a.JSON", "{\"k\": \"# tswap: pin:json\"}");
        Assert.Contains("  ✓ pin:json (line 1)\n", r.Text);
        Assert.Equal((0, "json"), (r.JsonExit, Prop(r.Entry, "words")));
    }

    [Fact]
    public void Json_TailFromTheString()
    {
        _m.Ok("5678", "ingest", "--rotate", "pin");
        var r = Check("a.json", "{\"k\": \"# tswap: pin:previous:json\",\n\"j\": 1}");
        Assert.Contains("  ✓ pin:previous:json (line 1)\n", r.Text);
        Assert.Equal((0, "pin:previous", "json"), (r.JsonExit, Prop(r.Entry, "name"), Prop(r.Entry, "words")));
    }

    [Fact]
    public void Json_Dotted()
    {
        var r = Check("a.json", "{\"k\": \"# tswap: db.username\"}");
        Assert.Contains("  ✗ (line 1) — BAD MARKER: Fields aren't substituted.\n", r.Text);
        Assert.Equal((1, "bad-marker"), (r.JsonExit, Prop(r.Entry, "status")));
    }

    [Fact]
    public void Json_NoName()
    {
        var r = Check("a.json", "{\"k\": \"# tswap: :plain\"}");
        Assert.Contains($"  ✗ (line 1) — BAD MARKER: {MarkerSyntax.UnknownPartReason}\n", r.Text);
        Assert.Equal((1, "", "bad-marker", MarkerSyntax.UnknownPartReason, null),
            (r.JsonExit, Prop(r.Entry, "name"), Prop(r.Entry, "status"), Prop(r.Entry, "problem"), Prop(r.Entry, "words")));
    }

    [Fact]
    public void Json_NotValid()
    {
        var r = Check("a.json", "{\"k\": \"\"  # tswap: pin}");
        Assert.Contains("  ✗ (line 1) — BAD MARKER: The file isn't valid JSON, so its markers can't be filled.\n", r.Text);
        Assert.Equal((1, "", "bad-marker"), (r.JsonExit, Prop(r.Entry, "name"), Prop(r.Entry, "status")));
    }

    /// <summary>A wordless marker in a file that isn't JSON: today's line, and JSON without words or problem.</summary>
    [Fact]
    public void Wordless_AsToday()
    {
        var path = _m.PathOf("a.yaml");
        File.WriteAllText(path, "k: \"\"  # tswap: pin\n");
        var r = Check("a.yaml", "k: \"\"  # tswap: pin\n");
        Assert.Contains("  ✓ pin (line 1)\n", r.Text);
        var json = _m.Run("", "check", path, "--json").Out.ReplaceLineEndings("\n");
        Assert.Equal(
            "{\n  \"results\": [\n    {\n      \"file\": " + JsonSerializer.Serialize(path) + ",\n      \"line\": 1,\n      \"name\": \"pin\",\n      \"status\": \"ok\"\n    }\n  ],\n  \"ok\": 1,\n  \"warning\": 0,\n  \"missing\": 0\n}\n",
            json);
    }

    /// <summary>#523: a bad marker's text can hold a stored value; neither output prints any of it.</summary>
    [Theory]
    [InlineData("a.yaml", "k: \"\"  # tswap: pin:hunter2-Zq9\n")]
    [InlineData("a.yaml", "k: \"\"  # tswap: hunter2-Zq9:\n")]
    [InlineData("a.yaml", "k: \"\"  # tswap: db.hunter2-Zq9\n")]
    [InlineData("a.yaml", "k: \"\"  # tswap: hunter2-Zq9:json\n")]
    [InlineData("a.json", "{\"k\": \"# tswap: hunter2-Zq9\"}")]
    [InlineData("a.json", "{\"k\": \"# tswap: :hunter2-Zq9\"}")]
    [InlineData("a.json", "{\"k\": \"# tswap: db.hunter2-Zq9\"}")]
    public void ABadMarkerHoldingAStoredValue_IsNotPrinted(string file, string content)
    {
        _m.Ok("hunter2-Zq9", "ingest", "db");
        var path = _m.PathOf(file);
        File.WriteAllText(path, content);

        foreach (var run in new[] { _m.Run("", "check", path), _m.Run("", "check", path, "--json") })
        {
            Assert.Equal(1, run.Exit);
            Assert.False((run.Out + run.Err).Contains("hunter2", StringComparison.Ordinal), "the value was printed");
        }
        var r = Check(file, content);
        Assert.Contains("  ✗ (line 1) — BAD MARKER: ", r.Text);
        Assert.Equal(("", "bad-marker"), (Prop(r.Entry, "name"), Prop(r.Entry, "status")));
        Assert.False(string.IsNullOrEmpty(Prop(r.Entry, "problem")), "the problem is given");
    }

    [Fact]
    public void ControlCharacters_PrintedSafely()
    {
        var r = Check("a.yaml", "k: \"\"  # tswap: pin:x\u001b[2J\n");
        Assert.Contains("  ✗ (line 1) — BAD MARKER:", r.Text);
        Assert.False(r.Text.Contains('\u001b'), "no escape character printed");
        Assert.Equal(1, r.Exit);
    }

    /// <summary>
    /// A file's name is the caller's text too (Unix allows ESC and LF in one): the text report prints its path on one
    /// line with each control character as '?', as <c>check --plaintext</c> does. Every other line, the exit code and
    /// the JSON report, which escapes control characters itself and keeps the name, stay as they were.
    /// </summary>
    [UnixFact("Windows refuses a control character in a file name")]
    public void ControlCharactersInAFileName_PrintedSafely()
    {
        const string name = "a\u001b[2J\nb.yaml";
        var path = _m.PathOf(name);
        var r = Check(name, "k: \"\"  # tswap: pin\n");

        var shown = Path.Combine(Path.GetDirectoryName(path)!, "a?[2J?b.yaml");
        Assert.Equal($"\n{shown}:\n  ✓ pin (line 1)\n\nSummary: 1 ok, 0 warning(s), 0 missing\n", r.Text);
        Assert.Equal((0, 0), (r.Exit, r.JsonExit));
        Assert.Equal(path, Prop(r.Entry, "file"));
        var json = _m.Run("", "check", path, "--json").Out;
        Assert.False(json.Contains('\u001b'), "no escape character in the JSON text");
        Assert.Contains("a\\u001B[2J\\nb.yaml", json);
    }

    /// <summary>The safe form is for printing only: files are still grouped and ordered by their real paths.</summary>
    [UnixFact("Windows refuses a control character in a file name")]
    public void ControlCharactersInFileNames_DoNotChangeTheOrder()
    {
        var folder = _m.PathOf("order");
        Directory.CreateDirectory(folder);
        string[] names = ["x\u0001b.yaml", "x!b.yaml", "x@b.yaml"];
        foreach (var name in names)
            File.WriteAllText(Path.Combine(folder, name), "k: \"\"  # tswap: pin\n");

        var text = _m.Run("", "check", folder).Out.ReplaceLineEndings("\n");

        // The order check has always used: its own files' real paths, sorted as strings.
        var real = names.Select(n => Path.Combine(folder, n)).OrderBy(p => p).ToList();
        var safe = real.Select(p => p.Replace('\u0001', '?')).ToList();
        Assert.NotEqual(safe.OrderBy(p => p), safe); // sorting the printed forms would give another order
        Assert.Equal(
            string.Concat(safe.Select(p => $"\n{p}:\n  ✓ pin (line 1)\n")) + "\nSummary: 3 ok, 0 warning(s), 0 missing\n",
            text);
    }

    [Fact]
    public void Burned_PrintsTheTail()
    {
        _m.Ok("", "burn", "pin", "test");
        var r = Check("a.yaml", "k: \"\"  # tswap: pin:plain\n");
        Assert.Contains("  ⚠ pin:plain (line 1) — BURNED, needs rotation\n", r.Text);
        Assert.Equal(2, r.Exit);
    }
}
