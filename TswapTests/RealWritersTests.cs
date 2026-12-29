using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using RedactingPty;
using TswapCli;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// #553: <c>run</c> masks a value however a real JSON or YAML writer prints it. The outputs are recorded
/// (<c>Fixtures/writers/outputs.json</c>, made by <c>write.py</c> beside it, with the writers' versions); .NET's own writer runs here.
/// A failure names the value and the writer, never the text.
/// </summary>
public sealed class RealWritersTests
{
    private static readonly string Folder =
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "TswapTests", "Fixtures", "writers"));

    /// <summary>Parts of every value, one at each end and one in the middle.</summary>
    private static readonly string[] Marks = ["Qz7vStart", "Mid4kx", "Wq9End"];

    /// <summary>What isn't masked, and why. A gap that is closed must go from this list.</summary>
    private static readonly Dictionary<(string Value, string Writer), string> KnownGaps = new()
    {
        [("pem", "node util.inspect")] = "joins pieces of the text with + over lines",
        [("own-conf", "node util.inspect")] = "the same",
        [("own-lead", "go-yaml v3")] = "drops the value's first line break: another value",
    };

    private sealed record Output(string Value, string[] Writers, string Text);

    private static Dictionary<string, string> Values() =>
        JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.Combine(Folder, "values.json")))!;

    private static List<Output> Recorded()
    {
        using var file = JsonDocument.Parse(File.ReadAllText(Path.Combine(Folder, "outputs.json")));
        return [.. file.RootElement.GetProperty("outputs").EnumerateArray().Select(o => new Output(o.GetProperty("value").GetString()!,
            [.. o.GetProperty("writers").EnumerateArray().Select(w => w.GetString()!)], o.GetProperty("text").GetString()!))];
    }

    private static IEnumerable<Output> Written(string name, string value)
    {
        var document = new { a = 1, k = new { @in = new[] { new { p = value, q = 2 } } }, z = 3 };
        foreach (var indented in new[] { false, true })
        {
            yield return new(name, [$"System.Text.Json, indented {indented}"], JsonSerializer.Serialize(document, new JsonSerializerOptions { WriteIndented = indented }));
            yield return new(name, [$"System.Text.Json relaxed, indented {indented}"],
                JsonSerializer.Serialize(document, new JsonSerializerOptions { WriteIndented = indented, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));
        }
        yield return new(name, ["System.Text.Json twice"], JsonSerializer.Serialize(JsonSerializer.Serialize(document)));
    }

    [Theory]
    [InlineData(int.MaxValue)]
    [InlineData(61)]
    [InlineData(7)]
    [InlineData(3)]
    public void EveryOutput_IsMasked(int chunk)
    {
        var values = Values();
        var outputs = Recorded().Concat(values.SelectMany(v => Written(v.Key, v.Value))).ToList();
        Assert.Equal(values.Keys.Order(), outputs.Select(o => o.Value).Distinct().Order());
        using var m = new FleetMachine("writers", SimulatedYubiKeyService.WithKeys(SerialA));
        VaultKey(m, InitRecordVault(m));
        foreach (var (name, value) in values)
        {
            var (exit, _, err) = m.Run(value, "ingest", name);
            Assert.True(exit == 0, $"{name}: {err}");
        }
        m.Ok("carrier-token-value", "ingest", "carrier");

        // The outputs go through what run gave its runner: one session's matchers and options.
        var pty = new RecordingPty();
        SortedSet<string> shown = [];
        pty.During = () =>
        {
            foreach (var output in outputs)
            {
                if (!IsMasked(output, new StreamRedactor(pty.Replacements!, pty.Options!.Matchers), chunk))
                    shown.UnionWith(output.Writers.Select(w => $"{output.Value}: {w}"));
            }
        };
        string[] command = ["run", "tool", "{{carrier}}"];
        CliRunner.Run(m.Context(new FakeConsole("") { Interleaved = true }, command) with { PtyRunner = () => pty }, command);

        Assert.Equal(KnownGaps.Keys.Select(g => $"{g.Value}: {g.Writer}").Order(StringComparer.Ordinal), shown.Order(StringComparer.Ordinal));
    }

    private static bool IsMasked(Output output, StreamRedactor redactor, int chunk)
    {
        var text = new StringBuilder();
        for (var i = 0; i < output.Text.Length; i += Math.Min(chunk, output.Text.Length))
            text.Append(redactor.ProcessChunk(output.Text.Substring(i, Math.Min(chunk, output.Text.Length - i))));
        var shown = text.Append(redactor.Flush()).ToString();
        var decoded = RunEscapedOutputTests.ReferenceDecode(RunEscapedOutputTests.ReferenceDecode(shown));
        return shown.Contains($"[REDACTED: {output.Value}]", StringComparison.Ordinal) && !Marks.Any(m => decoded.Contains(m, StringComparison.Ordinal));
    }

    /// <summary>The recorded outputs are of the values beside them, not of older ones.</summary>
    [Fact]
    public void RecordedOutputs_HoldTheValues()
    {
        var values = Values();
        Assert.All(values, v => Assert.True(Marks.All(m => v.Value.Contains(m, StringComparison.Ordinal)), v.Key));
        foreach (var output in Recorded().Where(o => o.Writers.Any(w => w.StartsWith("python json, ", StringComparison.Ordinal))))
        {
            using var document = JsonDocument.Parse(output.Text);
            Assert.True(values[output.Value] == document.RootElement.GetProperty("k").GetProperty("in")[0].GetProperty("p").GetString(), output.Value);
        }
    }
}
