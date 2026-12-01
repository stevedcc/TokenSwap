using System.Text;
using TswapCore;
using TswapCore.Fingerprints;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 4 (controller ruling, fail closed, plan-033): an invariant over generated files for
/// <c>tocomment</c>. Every occurrence of a value the index holds as a value a merge set aside (<c>name:discarded</c>)
/// ends in <b>exactly one</b> report, never none and never two: its own <see cref="SkippedReason.SetAside"/>, the report of
/// another token that holds the same value (taken, so the value is gone, or rejected and reported), or T63's continuation
/// reasons (which name every token on such a line). A value no longer in the file (a replacement covered it whole) has
/// none; a short value inside a word is no occurrence (T30). The generator is seeded (no clock, no unseeded randomness);
/// a failing file is shrunk line by line and printed. Every value is an inert random marker.
/// </summary>
public sealed class ToCommentDiscardedInvariantTests(ITestOutputHelper output)
{
    private const int Seed = 4_312;
    private const int Cases = 400;
    private const string Alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private static readonly byte[] Key = [.. Enumerable.Range(11, 32).Select(i => (byte)i)];

    /// <summary>One generated file: the values of its tokens and its lines (each a template over one or two placements).</summary>
    private sealed record Case(IReadOnlyList<(string Token, string Value)> Values, IReadOnlyList<Line> Lines)
    {
        public string Render() => string.Concat(Lines.Select(l => l.Text + "\n"));
    }

    /// <summary>A generated line (or a few, for a block or a continuation), and a block placement of a multi-line value.</summary>
    private sealed record Line(string Text, string? BlockValue = null);

    [Fact]
    public void Tocomment_EveryDiscardedOccurrence_EndsInExactlyOneReport_NeverNoneNeverTwo_OverGeneratedFiles()
    {
        using var keys = FingerprintKeys.Derive(Key);
        var rng = new Random(Seed);
        var checkedOccurrences = 0;
        for (var n = 0; n < Cases; n++)
        {
            var @case = Generate(rng);
            var (failure, count) = Check(@case, keys);
            if (failure is not null)
            {
                var minimal = Shrink(@case, keys);
                var (minimalFailure, _) = Check(minimal, keys);
                Assert.Fail($"Case {n} (seed {Seed}) breaks the invariant: {minimalFailure ?? failure}\n" +
                    $"Minimal counter-example (values: {string.Join(", ", minimal.Values.Select(v => $"{v.Token}={Escape(v.Value)}"))}):\n" +
                    minimal.Render());
            }
            checkedOccurrences += count;
        }
        output.WriteLine($"{checkedOccurrences} occurrences checked over {Cases} files.");
        Assert.True(checkedOccurrences >= Cases, $"Only {checkedOccurrences} occurrences were checked: the generator places too few.");
    }

    private static string Escape(string value) => value.Replace("\n", "\\n");

    // ── the generator ───────────────────────────────────────────────────────────────

    private static string Random(Random rng, string prefix, int length) =>
        prefix + new string([.. Enumerable.Range(0, length).Select(_ => Alnum[rng.Next(Alnum.Length)])]);

    private static string B64(string value) => Convert.ToBase64String(Encoding.UTF8.GetBytes(value));

    private static Case Generate(Random rng)
    {
        var vx = Random(rng, "Xc", 14);
        var vy = Random(rng, "Yc", 14);
        var d1 = Random(rng, "Da", 14);
        var d2 = Random(rng, "Db", 14);
        var d3 = Random(rng, "Ds", 4);
        var dm = Random(rng, "Ma", 12) + "\n" + Random(rng, "Mb", 12);
        string? overlap = null;
        switch (rng.Next(10))
        {
            case 0 or 1: vy = d1; break; // y's current value is x's entry
            case 2: vy = "Yp-" + d1 + "-q"; break; // y's value holds x's entry as a proper part
            case 3: d2 = d1; break; // x and z hold one value
            // z's entry starts inside x's value and runs past it: into prose, or into a comment, so that x is replaced and
            // covers the entry only in part.
            case 4: d2 = vx[^5..] + " tl" + Random(rng, "", 4); overlap = vx + d2[5..]; break;
            case 7: d2 = vx[^5..] + " # n" + Random(rng, "", 4); overlap = vx + d2[5..]; break;
            case 5: vy = dm; break; // y's current value is m's multi-line entry
            case 6: d1 = Random(rng, "Da", 6) + " " + Random(rng, "Dc", 6); break; // an entry with a space
        }
        List<(string, string)> values = [("x", vx), ("y", vy), ("x:discarded", d1), ("z:discarded", d2), ("w:discarded", d3), ("m:discarded", dm)];
        List<string> pool = [vx, vy, d1, d2, d3, dm, B64(d1), B64(d2), "Pa" + Random(rng, "", 14)];
        if (overlap is not null)
            pool.Add(overlap);
        pool = [.. pool.Distinct().OrderBy(_ => rng.Next())];

        List<Line> lines = [];
        var count = rng.Next(1, 5);
        for (var k = 0; k < count && pool.Count > 0; k++)
        {
            var p = pool[^1];
            pool.RemoveAt(pool.Count - 1);
            var multi = p.Contains('\n');
            var template = multi ? new[] { 1, 2, 3, 7 }[rng.Next(4)] : rng.Next(1, 10);
            switch (template)
            {
                case 1: lines.Add(new($"k{k}: {(multi ? "\"" + p + "\"" : p)}")); break;
                case 2: lines.Add(new($"k{k}: \"{p}\"")); break;
                case 3: lines.Add(new($"say {p} here")); break;
                case 4: lines.Add(new($"ab{p}cd")); break;
                case 5: lines.Add(new($"K{k}={p}")); break;
                case 6: lines.Add(new($"k{k}: {p} # note")); break;
                case 7:
                    var content = string.Join("\n", p.Split('\n').Select(l => "  " + l));
                    lines.Add(new($"b{k}: |{(rng.Next(2) == 0 ? "-" : "")}\n{content}", multi ? p : null));
                    break;
                case 8:
                    // A replaced value, then a deeper-indented base64-looking continuation line (T63) when p looks like one.
                    lines.Add(new(p.Length >= 16 && p.All(char.IsLetterOrDigit) ? $"k{k}: {vx}\n    {p}" : $"k{k}: {p}"));
                    break;
                default:
                    var q = pool.Count > 0 ? pool[^1] : vx;
                    if (pool.Count > 0 && !q.Contains('\n'))
                        pool.RemoveAt(pool.Count - 1);
                    lines.Add(new(q.Contains('\n') ? $"k{k}: {p}" : $"k{k}: {p} # {q}"));
                    break;
            }
        }
        return new Case(values, lines);
    }

    private static Case Shrink(Case @case, FingerprintKeys keys)
    {
        var current = @case;
        for (var changed = true; changed;)
        {
            changed = false;
            for (var i = 0; i < current.Lines.Count && current.Lines.Count > 1; i++)
            {
                var smaller = current with { Lines = [.. current.Lines.Where((_, j) => j != i)] };
                if (Check(smaller, keys).Failure is not null)
                {
                    current = smaller;
                    changed = true;
                    break;
                }
            }
        }
        return current;
    }

    // ── the oracle ──────────────────────────────────────────────────────────────────

    /// <summary>The first broken rule (null: none) and how many occurrences were checked.</summary>
    private static (string? Failure, int Checked) Check(Case @case, FingerprintKeys keys)
    {
        var content = @case.Render();
        List<(string, bool, FingerprintSet)> sets = [];
        foreach (var (token, value) in @case.Values)
            sets.Add((token, false, Fingerprinter.Compute(Encoding.UTF8.GetBytes(value), keys)));
        var report = new SecretMatcher(FingerprintIndex.Build(sets, keys), new HashSet<string>()).ToCommentReport(content);
        var outputText = report.Content;
        List<int> lineStarts = [0];
        for (var at = content.IndexOf('\n'); at >= 0; at = content.IndexOf('\n', at + 1))
            lineStarts.Add(at + 1);
        int LineOf(int at)
        {
            var i = lineStarts.BinarySearch(at);
            return i >= 0 ? i + 1 : ~i;
        }

        var checkedCount = 0;
        foreach (var value in @case.Values.Where(v => v.Token.EndsWith(SecretsDb.DiscardedSuffix, StringComparison.Ordinal)).Select(v => v.Value).Distinct())
        {
            var group = @case.Values.Where(v => v.Value == value).Select(v => v.Token).ToHashSet(StringComparer.Ordinal);
            // The placement: the value (or its base64) once in the file, or a block placed with it as its content.
            List<(int Start, string Text)> found = [];
            foreach (var text in new[] { value, B64(value) })
            {
                for (var at = content.IndexOf(text, StringComparison.Ordinal); at >= 0; at = content.IndexOf(text, at + 1, StringComparison.Ordinal))
                    found.Add((at, text));
            }
            var blocks = @case.Lines.Where(l => l.BlockValue == value).ToList();
            int first, last;
            string placed;
            bool shortInWord;
            if (found.Count == 1 && blocks.Count == 0)
            {
                var (start, text) = found[0];
                (first, last, placed) = (LineOf(start), LineOf(start + text.Length - 1), text);
                shortInWord = text.Length < Validation.ShortValueLength && !TokenBoundary.IsDelimited(content, start, text.Length);
            }
            else if (found.Count == 0 && blocks.Count == 1)
            {
                var keyLine = LineOf(content.IndexOf(blocks[0].Text, StringComparison.Ordinal));
                (first, last, placed, shortInWord) = (keyLine + 1, keyLine + value.Split('\n').Length, value.Split('\n')[0], false);
            }
            else
                continue; // not placed, or placed more than once: no single occurrence to judge

            var third = Math.Max(4, placed.Length / 3);
            var survived = outputText.Contains(placed[..Math.Min(third, placed.Length)], StringComparison.Ordinal)
                || outputText.Contains(placed[^Math.Min(third, placed.Length)..], StringComparison.Ordinal);
            List<(string Token, string Reason)> reports =
            [
                .. report.Skipped.Where(s => group.Contains(s.Token) && s.FirstLine <= last && first <= s.LastLine).Select(s => (s.Token, s.Reason.ToString())),
                .. report.Unreplaced.Where(u => group.Contains(u.Token) && first <= u.LineNumber && u.LineNumber <= last).Select(u => (u.Token, "Unreplaced")),
            ];
            var described = $"value {Escape(value)} of {string.Join("/", group.Order(StringComparer.Ordinal))} on lines {first}-{last} " +
                $"(survived: {survived}) got [{string.Join(", ", reports.Select(r => $"{r.Token}:{r.Reason}"))}]";
            checkedCount++;
            if (shortInWord || !survived)
            {
                if (reports.Count != 0)
                    return ($"{described}, expected none ({(shortInWord ? "a short value inside a word is no occurrence" : "the value is gone")})", checkedCount);
                continue;
            }
            // T63 names every token on a continuation line it keeps: one report per token, at least one.
            var continuation = reports.Count > 0 && reports.All(r => r.Reason is nameof(SkippedReason.ContinuationLine) or nameof(SkippedReason.InBlockScalar));
            if (continuation ? reports.Select(r => r.Token).Distinct().Count() != reports.Count : reports.Count != 1)
                return ($"{described}, expected exactly one", checkedCount);
        }
        return (null, checkedCount);
    }
}
