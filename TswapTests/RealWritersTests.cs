using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using RedactingPty;
using TswapCli;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// #553: <c>run</c> masks a value however a real JSON or YAML writer prints it. The outputs are recorded
/// (<c>outputs.json</c> and <c>outputs-more.json</c> in <c>Fixtures/writers</c>, made by the scripts there,
/// with the writers' versions); .NET's own writer runs here.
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
        [("own-allin", "yaml-cpp, literal")] = "writes no indentation indicator, so the first line's spaces are lost: another value",
        [("own-allinnl", "yaml-cpp, literal")] = "the same",
        // YAML 1.1 also breaks lines at NEL, LS and PS, and these writers indent the text after one.
        [("unicodebreaks", "jackson yaml, few quotes")] = "indents after NEL, LS and PS",
        [("unicodebreaks", "snakeyaml")] = "the same",
        [("unicodebreaks", "snakeyaml, block")] = "the same",
        [("unicodebreaks", "YamlDotNet")] = "the same",
        [("unicodebreaks", "YamlDotNet, SingleQuoted")] = "the same",
        [("unicodebreaks", "YamlDotNet, Literal")] = "the same",
        [("unicodebreaks", "YamlDotNet, Folded")] = "the same",
    };

    private sealed record Output(string Value, string[] Writers, string Text);

    private static Dictionary<string, string> Values() =>
        JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.Combine(Folder, "values.json")))!;

    private static List<Output> Recorded() => [.. Recorded("outputs.json"), .. Recorded("outputs-more.json")];

    private static List<Output> Recorded(string name)
    {
        using var file = JsonDocument.Parse(File.ReadAllText(Path.Combine(Folder, name)));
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
    [InlineData("whole", int.MaxValue, false)]
    [InlineData("in 61s", 61, false)]
    [InlineData("in 61s, as a terminal writes line ends", 61, true)]
    [InlineData("in 7s", 7, false)]
    [InlineData("in 3s", 3, false)]
    public void EveryOutput_IsMasked(string how, int chunk, bool onlcr)
    {
        var values = Values();
        Assert.NotEmpty(values);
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
        var looked = 0;
        pty.During = () =>
        {
            foreach (var output in outputs)
            {
                var printed = onlcr ? output with { Text = output.Text.Replace("\n", "\r\n") } : output;
                if (!IsMasked(printed, new StreamRedactor(pty.Replacements!, pty.Options!.Matchers), chunk))
                    shown.UnionWith(output.Writers.Select(w => $"{output.Value}: {w}"));
                looked++;
            }
        };
        string[] command = ["run", "tool", "{{carrier}}"];
        var console = new FakeConsole("") { Interleaved = true };
        var ran = CliRunner.Run(m.Context(console, command) with { PtyRunner = () => pty }, command);

        // run catches what the redactor throws: without these, every output after it would go unlooked at.
        Assert.True(ran == 0, $"{how}: exit {ran}: {console.OutText}");
        Assert.Equal(1, pty.Starts);
        Assert.Equal(outputs.Count, looked);
        Assert.NotEmpty(pty.Options!.Matchers);
        var gaps = KnownGaps.ToDictionary(g => $"{g.Key.Value}: {g.Key.Writer}", g => g.Value, StringComparer.Ordinal);
        Assert.True(shown.IsSubsetOf(gaps.Keys), $"{how}: shown: {string.Join("; ", shown.Except(gaps.Keys))}");
        Assert.True(shown.IsSupersetOf(gaps.Keys),
            $"{how}: masked now, take it from the list: {string.Join("; ", gaps.Where(g => !shown.Contains(g.Key)).Select(g => $"{g.Key} ({g.Value})"))}");
    }

    private static bool IsMasked(Output output, StreamRedactor redactor, int chunk)
    {
        var text = new StringBuilder();
        for (int i = 0, length; i < output.Text.Length; i += length)
        {
            length = Math.Min(chunk, output.Text.Length - i);
            text.Append(redactor.ProcessChunk(output.Text.Substring(i, length)));
        }
        var shown = text.Append(redactor.Flush()).ToString();
        return shown.Contains($"[REDACTED: {output.Value}]", StringComparison.Ordinal) && !MarksIn(shown).Any();
    }

    private static IEnumerable<string> MarksIn(string text)
    {
        var decoded = RunEscapedOutputTests.ReferenceDecode(RunEscapedOutputTests.ReferenceDecode(text));
        return Marks.Where(m => decoded.Contains(m, StringComparison.Ordinal));
    }

    /// <summary>The recorded outputs are of the values beside them, not of older ones, and each shows every mark before it is masked.</summary>
    [Fact]
    public void RecordedOutputs_HoldTheValues()
    {
        var values = Values();
        Assert.All(values, v => Assert.True(Marks.All(m => v.Value.Contains(m, StringComparison.Ordinal)), v.Key));
        HashSet<string> compared = [];
        foreach (var output in Recorded())
        {
            // SnakeYAML and Symfony write a value with control characters as base64.
            var binary = Regex.Match(output.Text, @"!!binary(?: \|-)?\s+(?<value>[A-Za-z0-9+/=]+)");
            var text = binary.Success ? Encoding.UTF8.GetString(Convert.FromBase64String(binary.Groups["value"].Value)) : output.Text;
            Assert.True(MarksIn(text).Count() == Marks.Length, $"{output.Value}: {output.Writers[0]}: a mark isn't in it");
            if (!output.Writers.Any(w => w.StartsWith("python json, ", StringComparison.Ordinal)))
                continue;
            compared.Add(output.Value);
            using var document = JsonDocument.Parse(output.Text);
            Assert.True(values[output.Value] == document.RootElement.GetProperty("k").GetProperty("in")[0].GetProperty("p").GetString(), output.Value);
        }
        Assert.Equal(values.Keys.Order(StringComparer.Ordinal), compared.Order(StringComparer.Ordinal));
    }
}
