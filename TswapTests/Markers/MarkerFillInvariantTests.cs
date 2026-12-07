using System.Text.Json;
using TswapCore;
using TswapCore.Markers;
using Xunit;
using Xunit.Abstractions;
using YamlDotNet.Core;
using YEvents = YamlDotNet.Core.Events;

namespace TswapTests.Markers;

/// <summary>
/// Brief T73 Task 4 (#171): the invariant test. Every generated case either fills exactly (I1) or is refused with one of
/// the value refusals, naming nothing about the value (I2); liveness and per-shape counters show the cases reach both.
/// Deterministic (a fixed-seed Random, no clock); a failing case is named by its index and shape, never its value.
/// </summary>
public class MarkerFillInvariantTests(ITestOutputHelper output)
{
    private const string Wordless = "wordless-value";
    private const string Sibling = "sibling-value";

    private sealed record Case(int Index, string Value, string Word, string? PlainType, int K, string Origin);

    private static readonly string[] Layouts = ["top", "nested", "sequence", "quoted-key", "explicit-key", "note"];

    /// <summary>Values generated as rotate does: int/int digits (first 1-9, length 1-15); str/str letter-led alphanumerics (8-64).</summary>
    private static IEnumerable<(string Value, string Origin)> Generated()
    {
        var random = new Random(171073);
        const string digits = "0123456789";
        const string letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        for (var i = 0; i < 40; i++)
        {
            var length = random.Next(1, 16);
            var value = new System.Text.StringBuilder().Append(digits[random.Next(1, 10)]);
            for (var j = 1; j < length; j++) value.Append(digits[random.Next(10)]);
            yield return (value.ToString(), "int/int");
        }
        for (var i = 0; i < 40; i++)
        {
            var length = random.Next(8, 65);
            var value = new System.Text.StringBuilder().Append(letters[random.Next(52)]);
            for (var j = 1; j < length; j++) value.Append((letters + digits)[random.Next(62)]);
            yield return (value.ToString(), "str/str");
        }
    }

    private static List<(string Value, string Origin)> Values()
    {
        var values = new List<(string, string)>();
        values.AddRange(EvilValues.Cases.Select(c => (c.Value.TrimEnd(), "evil")));
        values.AddRange(Generated());
        foreach (var row in YamlTypesFitsPlainTests.Rows())
            values.Add(((string)row[0], "fits-table"));
        foreach (var row in (IEnumerable<object[]>)MarkerFillTests.PlainHostile())
            values.Add(((string)row[0], "hostile"));
        values.Add(("a\uD800b", "hostile")); // the lone surrogate, kept out of theory data
        return values.Distinct().ToList();
    }

    private static List<Case> Cases()
    {
        var cases = new List<Case>();
        var k = new Dictionary<string, int> { [""] = 0, ["plain"] = 0, ["single"] = 0 };
        void Add(string value, string word, string? plainType, string origin)
        {
            cases.Add(new Case(cases.Count, value, word, plainType, k[word], origin));
            k[word]++;
        }
        // Every value x word first (a plain case with the value's own allowed pair, or with no plain-type field when its
        // pair isn't allowed), then the extra plain cases with a wrong allowed pair.
        var values = Values();
        foreach (var (value, origin) in values)
        {
            Add(value, "", null, origin);
            Add(value, "single", null, origin);
            var own = YamlTypes.PlainTypeOf(value);
            if (YamlTypes.TryParsePlainType(own, out _, out _))
                Add(value, "plain", own, origin);
            else
                Add(value, "plain", null, origin + "-no-type");
        }
        foreach (var (value, origin) in values)
        {
            var own = YamlTypes.PlainTypeOf(value);
            if (YamlTypes.TryParsePlainType(own, out _, out _))
                Add(value, "plain", own == "str/str" ? "int/int" : "str/str", origin + "-wrong-type");
        }
        return cases;
    }

    private sealed record Built(string Input, int Placeholder, int WordlessPlaceholder, int SiblingPlaceholder, int Line, string Tail, string Token, string Shape,
        bool Crlf, bool Bom, bool ThreeDocs, string Layout, char Quote);

    private static Built Build(Case c)
    {
        var layout = Layouts[c.K % 6];
        var crlf = c.K / 6 % 2 == 1;
        var bom = c.K / 12 % 2 == 1;
        var threeDocs = c.K / 24 % 2 == 1;
        var previous = c.K / 48 % 2 == 1;
        var quote = c.K % 5 == 0 ? '\'' : '"';
        var token = previous ? "pin:previous" : "pin";
        var tail = c.Word.Length == 0 ? token : $"{token}:{c.Word}";
        var placeholder = $"{quote}{quote}";
        var marker = $"{placeholder}  # tswap: {tail}" + (layout == "note" ? "  # note" : "");
        var target = layout switch
        {
            "top" or "note" => $"pin: {marker}\n",
            "nested" => $"a:\n  pin: {marker}\n",
            "sequence" => $"list:\n  - pin: {marker}\n",
            "quoted-key" => $"\"a#b\": {marker}\n",
            _ => $"? pin\n: {marker}\n",
        };
        // Beyond the brief's siblings: a worded one (n:single), so that every case, the wordless ones included, is filled by
        // the YAML engine (D3 sends a file without words to today's line engine, which turns CRLF into LF).
        var template = "base: &a x\ncopy: *a\nt: !!str 5\ndup: 1\ndup: 2\ns: 'q'  # a note\n" + target +
                       "w: \"\"  # tswap: w\nn: ''  # tswap: n:single\n";
        var text = threeDocs ? "x: 1\n---\n" + template + "---\ny: 2\n" : template;
        var markerAt = text.IndexOf("  # tswap: " + tail, StringComparison.Ordinal);
        var line = text[..markerAt].Count(ch => ch == '\n') + 1;
        if (crlf) text = text.Replace("\n", "\r\n");
        if (bom) text = "\uFEFF" + text;
        var at = text.IndexOf(placeholder + "  # tswap: " + tail, StringComparison.Ordinal);
        var wordlessAt = text.IndexOf("\"\"  # tswap: w", StringComparison.Ordinal);
        var siblingAt = text.IndexOf("''  # tswap: n:single", StringComparison.Ordinal);
        var shape = $"{layout}, word '{c.Word}', {(crlf ? "crlf" : "lf")}, {(bom ? "bom" : "no bom")}, {(threeDocs ? "3 docs" : "1 doc")}, " +
                    $"{(previous ? "previous" : "current")}, quote {quote}, {c.Origin}";
        return new Built(text, at, wordlessAt, siblingAt, line, tail, token, shape, crlf, bom, threeDocs, layout, quote);
    }

    private static SecretsDb Db(Case c, bool previous)
    {
        var fields = c.PlainType is null ? null : new Dictionary<string, string> { ["plain-type"] = c.PlainType };
        var pin = previous
            ? new Secret("current-other-value", TestTime.Fixed, TestTime.Fixed) { Fields = fields, PreviousValue = c.Value }
            : new Secret(c.Value, TestTime.Fixed, TestTime.Fixed) { Fields = fields };
        return new SecretsDb(new Dictionary<string, Secret>
        {
            ["pin"] = pin,
            ["w"] = new Secret(Wordless, TestTime.Fixed, TestTime.Fixed),
            ["n"] = new Secret(Sibling, TestTime.Fixed, TestTime.Fixed),
        }) { KeepsPreviousValues = true };
    }

    private static int NodeAt(MarkerYamlDocument d, int start) =>
        d.Nodes.ToList().FindIndex(n => n.Event is YEvents.Scalar && n.Start == start);

    [Fact]
    public void EveryCase_FillsExactly_OrIsRefusedNamingNothing()
    {
        var cases = Cases();
        var filledBy = new Dictionary<string, int>();
        int crlf = 0, bom = 0, threeDocs = 0, plainRefusals = 0, noTypeRefusals = 0, singleRefusals = 0;
        foreach (var c in cases)
        {
            var b = Build(c);
            var label = $"case {c.Index} ({b.Shape})";
            var previous = b.Token.EndsWith(":previous", StringComparison.Ordinal);
            var warnings = new StringWriter();
            string? filled = null;
            string? refusal = null;
            try
            {
                filled = Apply.ApplySecretsReporting(b.Input, Db(c, previous), warnings).Content;
            }
            catch (TswapException e)
            {
                refusal = e.Message;
            }

            if (filled is not null)
            {
                // I1, read back with MarkerYaml.Read, not through Verify.
                var before = MarkerYaml.Read(b.Input);
                var after = MarkerYaml.Read(filled);
                Assert.True(before.Nodes.Count == after.Nodes.Count, $"{label}: node count");
                var target = NodeAt(before, b.Placeholder);
                var wordless = NodeAt(before, b.WordlessPlaceholder);
                var sibling = NodeAt(before, b.SiblingPlaceholder);
                Assert.True(target >= 0 && wordless >= 0 && sibling >= 0, $"{label}: placeholders found");
                var t = (YEvents.Scalar)after.Nodes[target].Event;
                var expectedStyle = c.Word switch
                {
                    "plain" => ScalarStyle.Plain,
                    "single" => ScalarStyle.SingleQuoted,
                    _ => b.Quote == '\'' && !Apply.HasControlCharacter(c.Value) ? ScalarStyle.SingleQuoted : ScalarStyle.DoubleQuoted,
                };
                Assert.True(t.Value == c.Value, $"{label}: the target holds the stored value");
                Assert.True(t.Style == expectedStyle, $"{label}: the word's style");
                var targetText = filled[after.Nodes[target].Start..after.Nodes[target].End];
                if (c.Word == "plain")
                    Assert.True(YamlTypes.PlainTypeOf(targetText) == c.PlainType, $"{label}: the text resolves as its plain-type");
                for (var i = 0; i < before.Nodes.Count; i++)
                {
                    if (i == target) continue;
                    if (before.Nodes[i].Event is YEvents.Scalar s0 && after.Nodes[i].Event is YEvents.Scalar s1)
                        Assert.True(i == wordless ? s1.Value == Wordless : i == sibling ? s1.Value == Sibling : s0.Value == s1.Value && s0.Style == s1.Style,
                            $"{label}: scalar {i} as in the template");
                    else
                        Assert.True(before.Nodes[i].Event.GetType() == after.Nodes[i].Event.GetType(), $"{label}: event {i}");
                }
                var a = after.Nodes[target];
                var w = after.Nodes[wordless];
                var n = after.Nodes[sibling];
                var restored = filled[..n.Start] + "''" + filled[n.End..];
                restored = restored[..w.Start] + "\"\"" + restored[w.End..];
                restored = restored[..a.Start] + $"{b.Quote}{b.Quote}" + restored[a.End..];
                Assert.True(restored == b.Input, $"{label}: the placeholders put back give the input");

                filledBy[$"{b.Layout}/{c.Word}"] = filledBy.GetValueOrDefault($"{b.Layout}/{c.Word}") + 1;
                if (b.Crlf) crlf++;
                if (b.Bom) bom++;
                if (b.ThreeDocs) threeDocs++;
            }
            else
            {
                // I2: exactly one of the value refusals for that marker, and nothing about the value.
                var plain = c.PlainType is null ? null : MarkerFillTests.Plain(b.Line, b.Tail, b.Token, c.PlainType);
                var noType = MarkerFillTests.NoPlainType(b.Line, b.Tail, "pin");
                var single = MarkerFillTests.Single(b.Line, b.Tail, b.Token);
                Assert.True(refusal == plain || refusal == noType || refusal == single, $"{label}: a value refusal");
                if (refusal == plain) plainRefusals++;
                else if (refusal == noType) noTypeRefusals++;
                else singleRefusals++;
                var said = refusal + warnings;
                Assert.True(warnings.ToString().Length == 0, $"{label}: nothing on the warnings writer");
                if (c.Value.Length >= 8)
                {
                    var forms = Redaction.Variants(c.Value).Concat([
                        c.Value.Replace("'", "''"), Apply.EscapeForDoubleQuotes(c.Value), JsonEncodedText.Encode(c.Value).ToString(),
                    ]);
                    foreach (var form in forms.Where(f => f.Length > 0))
                        Assert.True(!said.Contains(form, StringComparison.Ordinal), $"{label}: no form of the value");
                }
            }

            // Liveness.
            if (c.Word.Length == 0)
                Assert.True(filled is not null, $"{label}: every value fills with no word");
            if (c.Word == "single" && MarkerFill.SingleSafe(c.Value))
                Assert.True(filled is not null, $"{label}: a single-safe value fills under single");
            if (c.Word == "plain" && c.Origin is "int/int" or "str/str" && c.PlainType == c.Origin)
                Assert.True(filled is not null, $"{label}: a generated value fills under plain with its own type");
        }

        output.WriteLine($"cases: {cases.Count}");
        foreach (var layout in Layouts)
            foreach (var word in new[] { "", "plain", "single" })
            {
                var n = filledBy.GetValueOrDefault($"{layout}/{word}");
                output.WriteLine($"filled {layout}/{(word.Length == 0 ? "none" : word)}: {n}");
                Assert.True(n >= 10, $"counter {layout}/{(word.Length == 0 ? "none" : word)} is {n}, under 10");
            }
        output.WriteLine($"filled crlf: {crlf}, bom: {bom}, three documents: {threeDocs}");
        output.WriteLine($"refusals: plain {plainRefusals}, no plain-type {noTypeRefusals}, single {singleRefusals}");
        Assert.True(crlf >= 50, $"counter crlf is {crlf}, under 50");
        Assert.True(bom >= 50, $"counter bom is {bom}, under 50");
        Assert.True(threeDocs >= 50, $"counter three-documents is {threeDocs}, under 50");
        Assert.True(plainRefusals >= 1, "the plain refusal is hit");
        Assert.True(noTypeRefusals >= 1, "the no-plain-type refusal is hit");
        Assert.True(singleRefusals >= 1, "the single refusal is hit");
    }
}
