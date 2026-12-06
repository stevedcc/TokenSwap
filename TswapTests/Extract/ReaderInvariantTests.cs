using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief T72 Task 4 (#171): the readers' generated invariant. One deterministic generator (<see cref="ReaderShapes"/>,
/// <c>new Random(171)</c>, no clock) plants one value in each file; for every file R1-R4 hold. Failures name the case,
/// the shape and the field, never a value; floors make sure every shape was generated.
/// </summary>
public class ReaderInvariantTests
{
    private const int YamlFiles = 4000;
    private const int JsonFiles = 2000;

    [Fact]
    public void EveryPlantedValue_IsReadAtItsSpan()
    {
        var random = new Random(171);
        var counters = ReaderShapes.YamlPairs.Concat(ReaderShapes.YamlDimensions).Select(d => "yaml." + d)
            .Concat(ReaderShapes.JsonDimensions.Select(d => "json." + d))
            .ToDictionary(d => d, _ => 0, StringComparer.Ordinal);
        var cases = EvilValues.Cases.ToDictionary(c => c.Name, _ => 0, StringComparer.Ordinal);

        var files = new List<GeneratedFile>();
        // Each value once per format first (where a shape can write it), then random shapes.
        foreach (var v in ReaderShapes.Values)
        {
            files.Add(ReaderShapes.Yaml(random, v));
            files.Add(ReaderShapes.Json(random, v));
        }
        while (files.Count(f => f.IsYaml) < YamlFiles) files.Add(ReaderShapes.Yaml(random));
        while (files.Count(f => !f.IsYaml) < JsonFiles) files.Add(ReaderShapes.Json(random));

        var failures = new List<string>();
        foreach (var file in files)
        {
            foreach (var label in file.Labels)
            {
                var counter = (file.IsYaml ? "yaml." : "json.") + label;
                if (counters.ContainsKey(counter)) counters[counter]++;
            }
            if (cases.ContainsKey(file.CaseName)) cases[file.CaseName]++;
            Check(file, failures);
        }

        Assert.True(failures.Count == 0, $"{failures.Count} failures; first: {string.Join(" | ", failures.Take(5))}");

        var low = counters.Where(c => c.Value < (c.Key.StartsWith("yaml.pair=", StringComparison.Ordinal) ? 3 : 20))
            .Select(c => $"{c.Key} = {c.Value}").ToList();
        Assert.True(low.Count == 0, $"counters below their floor: {string.Join(", ", low)}");
        var missing = cases.Where(c => c.Value == 0).Select(c => c.Key).ToList();
        Assert.True(missing.Count == 0, $"corpus cases never planted: {string.Join(", ", missing)}");
    }

    private static void Check(GeneratedFile file, List<string> failures)
    {
        var label = $"{file.CaseName}, {(file.IsYaml ? "yaml" : "json")} {file.Shape}";
        void Fail(string field) => failures.Add($"{label}, {field}");

        var result = file.IsYaml ? YamlScalarReader.Read(file.Yaml!) : JsonScalarReader.Read(file.Json);
        if (result.Failure is not null)
        {
            Fail($"read failed: {result.Failure}");
            return;
        }

        // R1: exactly one scalar at the planted line and column, with the planted fields.
        var at = result.Scalars.Where(s => s.Line == file.Line && s.Column == file.Column).ToList();
        if (at.Count != 1)
        {
            Fail($"{at.Count} scalars at the planted line and column");
            return;
        }
        var s = at[0];
        if (s.Position != file.Position) Fail($"position {s.Position}");
        if (s.Style != file.Style) Fail($"style {s.Style}");
        if (YamlScalarReaderTests.PathText(s.Path) != file.Path) Fail("key path");
        if (s.Document != file.Document) Fail($"document {s.Document}");
        if (s.DuplicateKey != file.Duplicate) Fail($"duplicate {s.DuplicateKey}");
        if (s.PairName != file.PairName) Fail("pair name");
        if (s.IsKey) Fail("is a key");
        if (file.IsYaml ? s.JsonType is not null : s.JsonType != file.JsonType || s.Tag is not null || s.Anchor is not null)
            Fail("json type, tag or anchor");

        // R2: its span slices exactly the token the generator wrote.
        if (s.Start != file.Start || s.End != file.End) Fail($"span [{s.Start},{s.End}) not [{file.Start},{file.End})");
        else if (file.IsYaml ? file.Yaml![s.Start..s.End] != file.Token
                 : System.Text.Encoding.UTF8.GetString(file.Json![s.Start..s.End]) != file.Token)
            Fail("slice");

        // R3: its value is the planted one (null for a JSON lone surrogate).
        if (s.Value != file.Value) Fail("value");

        // R4: exactly the planted comments, with their spans and texts.
        if (result.Comments.Count != file.Comments.Count) Fail($"{result.Comments.Count} comments, {file.Comments.Count} planted");
        else
            for (var i = 0; i < file.Comments.Count; i++)
            {
                var (a, e) = (result.Comments[i], file.Comments[i]);
                if (a.Start != e.Start || a.End != e.End || a.Line != e.Line || a.Column != e.Column)
                    Fail($"comment {i} at [{a.Start},{a.End}) {a.Line}:{a.Column}, planted [{e.Start},{e.End}) {e.Line}:{e.Column}");
                else if (a.Text != e.Text) Fail($"comment {i} text");
            }
    }
}
