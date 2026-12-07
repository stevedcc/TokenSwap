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
        Assert.Contains($"  ✗ pin:bogus (line 1) — BAD MARKER: {MarkerSyntax.UnknownPartReason}\n", r.Text);
        Assert.Equal((1, 1), (r.Exit, r.JsonExit));
        Assert.Equal(("pin:bogus", "bad-marker", MarkerSyntax.UnknownPartReason, null),
            (Prop(r.Entry, "name"), Prop(r.Entry, "status"), Prop(r.Entry, "problem"), Prop(r.Entry, "words")));
    }

    [Fact]
    public void Dotted_OneEntry()
    {
        var r = Check("a.yaml", "k: \"\"  # tswap: db.username\n");
        Assert.Contains("  ✗ db.username (line 1) — BAD MARKER: Fields aren't substituted.\n", r.Text);
        Assert.Equal((1, 1, 1), (r.Exit, r.JsonExit, r.Entries));
        Assert.Equal("bad-marker", Prop(r.Entry, "status"));
    }

    [Fact]
    public void JsonWord_InYaml()
    {
        var r = Check("a.yaml", "k: \"\"  # tswap: pin:json\n");
        Assert.Contains($"  ✗ pin:json (line 1) — BAD MARKER: {JsonInOther}\n", r.Text);
        Assert.Equal((1, "bad-marker"), (r.JsonExit, Prop(r.Entry, "status")));
    }

    [Fact]
    public void Json_Wordless()
    {
        var r = Check("a.json", "{\"k\": \"# tswap: pin\"}");
        Assert.Contains($"  ✗ pin (line 1) — BAD MARKER: {JsonProblem}\n", r.Text);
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
        Assert.Contains("  ✗ db.username (line 1) — BAD MARKER: Fields aren't substituted.\n", r.Text);
        Assert.Equal((1, "bad-marker"), (r.JsonExit, Prop(r.Entry, "status")));
    }

    [Fact]
    public void Json_NoName()
    {
        var r = Check("a.json", "{\"k\": \"# tswap: :plain\"}");
        Assert.Contains($"  ✗ :plain (line 1) — BAD MARKER: {MarkerSyntax.UnknownPartReason}\n", r.Text);
        Assert.Equal((1, ":plain", "bad-marker", MarkerSyntax.UnknownPartReason, null),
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

    [Fact]
    public void ControlCharacters_PrintedSafely()
    {
        var r = Check("a.yaml", "k: \"\"  # tswap: pin:x\u001b[2J\n");
        Assert.Contains("  ✗ pin:x?[2J (line 1) — BAD MARKER:", r.Text);
        Assert.False(r.Text.Contains('\u001b'), "no escape character printed");
        Assert.Equal(1, r.Exit);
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
