using System.Text;
using TswapCore;
using Xunit;
using static TswapTests.CheckPlaintext.PlaintextTestMatcher;

namespace TswapTests.CheckPlaintext;

/// <summary>
/// Brief B6, Task 1: the invariant of <c>check --plaintext</c>'s scan over generated files (file kind x line ending x
/// shape), with per-shape counters and floors, and its agreement with <c>redact</c> and with plain <c>check</c>'s marker
/// scan. Fixtures are written as bytes; assertions compare findings, never texts holding a value.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class PlaintextScanInvariantTests : IDisposable
{
    private readonly PlaintextTestMatcher _m = new();
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "b6-inv-" + Guid.NewGuid().ToString("N"));

    public PlaintextScanInvariantTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        _m.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private enum Kind { Yaml, Json, Txt }

    /// <summary>One shape: its YAML lines, its JSON member lines (null: no JSON case), and the token expected per kind.</summary>
    private sealed record Shape(string Name, string[]? Yaml, string[]? Json, string? YamlToken, string? JsonToken, string? TxtToken);

    private static readonly string B64Db = Convert.ToBase64String(Encoding.UTF8.GetBytes(Db));

    private static readonly Shape[] Shapes =
    [
        new("plain", ["key: Kv8-moth-Rain-27"], ["\"key\": \"Kv8-moth-Rain-27\","], "db", "db", "db"),
        new("discarded", ["key: Old-lamp-Fog-81"], ["\"key\": \"Old-lamp-Fog-81\","], "db:discarded", "db:discarded", "db:discarded"),
        new("double-hex", [$"key: \"Kv8-moth-R{Bs}x61in-27\""], null, "db", null, null),
        new("unicode-escape", [$"key: \"Kv8-moth-R{Bs}u0061in-27\""], [$"\"key\": \"Kv8-moth-R{Bs}u0061in-27\","], "db", "db", null),
        new("escaped-key", [$"\"Kv8-moth-R{Bs}u0061in-27\": x"], [$"\"Kv8-moth-R{Bs}u0061in-27\": \"x\","], "db", "db", null),
        new("single-doubled", ["key: 'it''s-Kv8-moth-27'"], null, "quoted", null, null),
        new("folded-plain", ["key: moth rain", "  kite 27"], null, "phrase", null, null),
        new("literal-block", ["key: |", "  line-one-Kv8", "  line-two-Rain"], null, "pem", null, null),
        new("folded-block", ["key: >", "  line-one-Kv8", "  line-two-Rain"], null, "pem", null, null),
        new("json-newline", null, [$"\"key\": \"line-one-Kv8{Bs}nline-two-Rain\","], null, "pem", null),
        new("base64", [$"key: {B64Db}"], [$"\"key\": \"{B64Db}\","], "db", "db", "db"),
        new("comment", ["# was Kv8-moth-Rain-27"], ["// was Kv8-moth-Rain-27"], "db", "db", "db"),
        new("as-key", ["Kv8-moth-Rain-27: x"], ["\"Kv8-moth-Rain-27\": \"x\","], "db", "db", "db"),
        new("short-token", ["pin: 7139"], ["\"pin\": 7139,"], "pin", "pin", "pin"),
        new("short-in-word", ["id: ab7139cd"], ["\"id\": \"ab7139cd\","], null, null, null),
        new("absent", ["key: nothing-here"], ["\"key\": \"nothing-here\","], null, null, null),
    ];

    /// <summary>The generated cases: every kind and line ending a shape has a spelling for (txt takes the YAML spelling).</summary>
    private static IEnumerable<(Shape Shape, Kind Kind, string Ending, string Name, byte[] Bytes, string? Token)> Cases()
    {
        foreach (var shape in Shapes)
        foreach (var kind in new[] { Kind.Yaml, Kind.Json, Kind.Txt })
        foreach (var ending in new[] { "\n", "\r\n" })
        {
            string[]? lines = kind switch
            {
                Kind.Json => shape.Json is { } json ? ["{", .. json, "\"last\": \"y\"", "}"] : null,
                _ => shape.Yaml is { } yaml ? ["first: x", .. yaml, "last: y"] : null,
            };
            if (lines is null)
                continue;
            var fileName = kind switch { Kind.Yaml => "values.yaml", Kind.Json => "values.json", _ => "notes.txt" };
            var token = kind switch { Kind.Yaml => shape.YamlToken, Kind.Json => shape.JsonToken, _ => shape.TxtToken };
            var name = $"{shape.Name} {fileName} {(ending == "\n" ? "LF" : "CRLF")}";
            yield return (shape, kind, ending, name, Encoding.UTF8.GetBytes(string.Join(ending, lines) + ending), token);
        }
    }

    [Fact]
    public void EveryShape_IsFoundExactlyWhereRedactWouldLabelIt()
    {
        Dictionary<string, (int Ran, int WithFinding, int WithoutFinding)> counts = [];
        var plainYamlFindings = -1;
        List<string> failures = [];
        foreach (var (shape, kind, _, name, bytes, token) in Cases())
        {
            var folder = Path.Combine(_dir, Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            var fileName = kind switch { Kind.Yaml => "values.yaml", Kind.Json => "values.json", _ => "notes.txt" };
            var file = Path.Combine(folder, fileName);
            File.WriteAllBytes(file, bytes);

            var result = PlaintextScan.Scan(folder, PlaintextScan.ResolveRoot(folder), _m.Matcher);

            List<(string, int, string?, string?)> expected = token is null ? [] : [(file, 2, token, null)];
            var actual = result.Findings.Select(f => (f.FilePath, f.Line, f.Token, f.Problem)).ToList();
            // Every failing case is collected and named (names and counts only, never a value), so one run shows them all.
            if (!expected.SequenceEqual(actual))
                failures.Add(name);
            if (result.FilesScanned != 1 || result.SkippedLinks != 0)
                failures.Add(name + ": counts");
            if (shape.Name == "plain" && kind == Kind.Yaml)
                plainYamlFindings = Math.Max(plainYamlFindings, result.Findings.Count);

            // Redact agreement: Matches' spans, labelled, are redact's output.
            var text = File.ReadAllText(file);
            var rebuilt = new StringBuilder();
            var position = 0;
            foreach (var span in _m.Matcher.Matches(text))
            {
                rebuilt.Append(text, position, span.Start - position).Append(RedactProcessor.Label(span.Token, span.Kind));
                position = span.End;
            }
            rebuilt.Append(text, position, text.Length - position);
            if (rebuilt.ToString().Replace("\r\n", "\n") != _m.Matcher.Redact(text))
                failures.Add(name + ": redact agreement");

            var c = counts.GetValueOrDefault(shape.Name);
            counts[shape.Name] = actual.Count > 0 ? (c.Ran + 1, c.WithFinding + 1, c.WithoutFinding) : (c.Ran + 1, c.WithFinding, c.WithoutFinding + 1);
        }

        Assert.True(failures.Count == 0, "failing cases: " + string.Join("; ", failures));

        // Floors: a shape dropped from the generator, or one whose cells stopped running, fails here.
        foreach (var shape in Shapes)
        {
            var c = counts.GetValueOrDefault(shape.Name);
            Assert.True(c.Ran >= 2, shape.Name + ": ran at least twice");
            string?[] cells = [.. new[] { (shape.Yaml, shape.YamlToken), (shape.Json, shape.JsonToken), (shape.Yaml, shape.TxtToken) }
                .Where(x => x.Item1 is not null).Select(x => x.Item2)];
            if (cells.Any(t => t is null))
                Assert.True(c.WithoutFinding >= 1, shape.Name + ": a finding-less case ran");
            if (cells.Any(t => t is not null))
                Assert.True(c.WithFinding >= 1, shape.Name + ": a case with a finding ran");
        }
        Assert.Equal(1, plainYamlFindings);
    }

    private static readonly byte[] Utf8Bom = [0xEF, 0xBB, 0xBF];

    /// <summary>Marker files for the ScanContent agreement: (file name, bytes).</summary>
    private static IEnumerable<(string Name, byte[] Bytes)> MarkerFiles()
    {
        string[] lines =
        [
            "apiVersion: v1",
            "kind: Secret",
            "data:",
            "  a: \"\"  # tswap: db",
            "",
            "  # a comment",
            "  b: \"\"  # tswap: other.field",
            "stringData:",
            "  c: \"\"  # tswap: db:previous",
        ];
        foreach (var (ending, label) in new[] { ("\n", "lf"), ("\r\n", "crlf"), ("\r", "cr") })
        foreach (var final in new[] { true, false })
        {
            var text = string.Join(ending, lines) + (final ? ending : "");
            yield return ($"m-{label}-{(final ? "final" : "nofinal")}.yaml", Encoding.UTF8.GetBytes(text));
            yield return ($"t-{label}-{(final ? "final" : "nofinal")}.txt", Encoding.UTF8.GetBytes(text));
        }
        yield return ("empty.yaml", []);
        yield return ("bom8.yaml", [.. Utf8Bom, .. Encoding.UTF8.GetBytes("a: \"\"  # tswap: db\nb: x\n")]);
        yield return ("bom16.yaml", [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes("a: \"\"  # tswap: db\r\nb: x\r\n")]);
        yield return ("values.json", Encoding.UTF8.GetBytes("{\n  \"k\": \"# tswap: db:json\",\n  \"j\": \"# tswap: db\"\n}\n"));
        yield return ("bad.json", Encoding.UTF8.GetBytes("{\n  \"k\": \"# tswap: db:json\",\n"));
    }

    [Fact]
    public void ScanContent_OfTheTextRead_EqualsScanFile()
    {
        var cases = 0;
        foreach (var (name, bytes) in MarkerFiles())
        {
            var path = Path.Combine(_dir, name);
            File.WriteAllBytes(path, bytes);

            var fromFile = Check.ScanFile(path);
            var fromContent = Check.ScanContent(path, File.ReadAllText(path));

            Assert.True(fromFile.Count == fromContent.Count, name + ": count");
            for (var i = 0; i < fromFile.Count; i++)
            {
                var (a, b) = (fromFile[i], fromContent[i]);
                var same = a.FilePath == b.FilePath && a.LineNumber == b.LineNumber && a.SecretName == b.SecretName
                    && a.UnderSecretData == b.UnderSecretData && a.Tail == b.Tail && a.Problem == b.Problem
                    && (a.Words ?? []).SequenceEqual(b.Words ?? []) && (a.Words is null) == (b.Words is null);
                Assert.True(same, $"{name}: marker {i}");
            }
            if (fromFile.Count > 0)
                cases++;
        }
        // Floor: the files with markers really produced markers (an empty comparison proves nothing).
        Assert.True(cases == 16, "marker files with markers: " + cases);
    }
}
