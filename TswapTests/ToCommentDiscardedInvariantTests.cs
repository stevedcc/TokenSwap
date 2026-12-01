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
    private const int Cases = 800;
    private const string Alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private static readonly byte[] Key = [.. Enumerable.Range(11, 32).Select(i => (byte)i)];

    /// <summary>One generated file: the values of its tokens and its lines (each a template over one or two placements).</summary>
    /// <param name="RelationValue">The value the relation is about (null for <c>none</c>): only its occurrences count for the relation's floor.</param>
    private sealed record Case(IReadOnlyList<(string Token, string Value)> Values, IReadOnlyList<Line> Lines, string Relation, string? RelationValue)
    {
        public string Render() => string.Concat(Lines.Select(l => l.Text + "\n"));
    }

    /// <summary>
    /// A generated line (or a few, for a block or a continuation), its generator shape, and a block placement of a
    /// multi-line value.
    /// </summary>
    private sealed record Line(string Text, string Shape, string? BlockValue = null);

    /// <summary>Code review t4r1 (MiMo Finding 4): each shape and relation must be judged at least this often.</summary>
    private const int Floor = 8;

    private static readonly string[] Shapes =
        ["value", "quoted", "prose", "in-word", "env", "comment", "block", "block-multi-line", "block-trailing-lf", "continuation",
         "two-values", "multi-line"];

    private static readonly string[] Relations =
        ["none", "y-is-entry", "y-holds-entry", "x-and-z", "straddle-prose", "straddle-comment", "y-is-multi", "space",
         "overlapping-multi", "previous-is-entry", "trailing-lf", "multi-m-and-z", "break-break", "break-space-break",
         "leading-break", "same-secret-inside", "same-secret-overlap", "same-secret-disjoint"];

    [Fact]
    public void Tocomment_EveryDiscardedOccurrence_EndsInExactlyOneReport_NeverNoneNeverTwo_OverGeneratedFiles()
    {
        using var keys = FingerprintKeys.Derive(Key);
        var rng = new Random(Seed);
        var checkedOccurrences = 0;
        Dictionary<string, int> byShape = Shapes.ToDictionary(s => s, _ => 0), byRelation = Relations.ToDictionary(r => r, _ => 0);
        for (var n = 0; n < Cases; n++)
        {
            var @case = Generate(rng);
            var (failure, count, judged) = Check(@case, keys);
            foreach (var (shape, value) in judged)
            {
                byShape[shape]++;
                // Code review t4r2 (GLM Minor 1): a relation counts only occurrences of its own value.
                if (@case.RelationValue is null || value == @case.RelationValue)
                    byRelation[@case.Relation]++;
            }
            if (failure is not null)
            {
                var minimal = Shrink(@case, keys);
                var (minimalFailure, _, _) = Check(minimal, keys);
                Assert.Fail($"Case {n} (seed {Seed}) breaks the invariant: {minimalFailure ?? failure}\n" +
                    $"Minimal counter-example (values: {string.Join(", ", minimal.Values.Select(v => $"{v.Token}={Escape(v.Value)}"))}):\n" +
                    minimal.Render());
            }
            checkedOccurrences += count;
        }
        output.WriteLine($"{checkedOccurrences} occurrences checked over {Cases} files.");
        output.WriteLine("By shape: " + string.Join(", ", byShape.Select(kv => $"{kv.Key} {kv.Value}")));
        output.WriteLine("By relation: " + string.Join(", ", byRelation.Select(kv => $"{kv.Key} {kv.Value}")));
        Assert.True(checkedOccurrences >= Cases, $"Only {checkedOccurrences} occurrences were checked: the generator places too few.");
        // Code review t4r1 (MiMo Finding 4): an edit that stops exercising one shape or relation fails here, not silently.
        Assert.All(byShape, kv => Assert.True(kv.Value >= Floor, $"Shape '{kv.Key}' was judged {kv.Value} times (floor {Floor})."));
        Assert.All(byRelation, kv => Assert.True(kv.Value >= Floor, $"Relation '{kv.Key}' was judged {kv.Value} times (floor {Floor})."));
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
        var vp = Random(rng, "Xp", 14);
        // A second value of x's secret (code review t4r3, GLM): x:discarded names every entry, so one token holds two values.
        string? d5 = null;
        string? overlap = null;
        string relation;
        switch (rng.Next(21))
        {
            case 0 or 1: vy = d1; relation = "y-is-entry"; break; // y's current value is x's entry
            case 2: vy = "Yp-" + d1 + "-q"; relation = "y-holds-entry"; break; // y's value holds x's entry as a proper part
            case 3: d2 = d1; relation = "x-and-z"; break; // x and z hold one value
            // z's entry starts inside x's value and runs past it: into prose, or into a comment, so that x is replaced and
            // covers the entry only in part.
            case 4: d2 = vx[^5..] + " tl" + Random(rng, "", 4); overlap = vx + d2[5..]; relation = "straddle-prose"; break;
            case 7: d2 = vx[^5..] + " # n" + Random(rng, "", 4); overlap = vx + d2[5..]; relation = "straddle-comment"; break;
            case 5: vy = dm; relation = "y-is-multi"; break; // y's current value is m's multi-line entry
            case 6: d1 = Random(rng, "Da", 6) + " " + Random(rng, "Dc", 6); relation = "space"; break; // an entry with a space
            // Code review t4r1 (MiMo Finding 1): z's multi-line entry starts on the last line of m's and runs past it.
            case 8 or 9:
                d2 = dm.Split('\n')[1] + "\n" + Random(rng, "Mc", 12);
                overlap = dm + "\n" + d2.Split('\n')[1];
                relation = "overlapping-multi";
                break;
            case 10: vp = d1; relation = "previous-is-entry"; break; // x's previous value is x's entry (GLM M6)
            case 11: d1 = Random(rng, "Da", 14) + "\n"; relation = "trailing-lf"; break; // only a final line break (GLM I1)
            case 12: d2 = dm; relation = "multi-m-and-z"; break; // m and z hold one multi-line value (code review t4r2, MiMo F2)
            // Code review t4r3 (MiMo Important 1): text on one line with whitespace line breaks around it.
            case 13: d1 = Random(rng, "Da", 14) + "\n\n"; relation = "break-break"; break;
            case 14: d1 = Random(rng, "Da", 14) + "\n \n"; relation = "break-space-break"; break;
            case 15: d1 = "\n" + Random(rng, "Da", 14); relation = "leading-break"; break;
            // Code review t4r3 (GLM): two values of x's secret: one inside the other, overlapping (multi-line), disjoint.
            case 16: d5 = d1[2..12]; relation = "same-secret-inside"; break;
            case 17:
                var p2 = Random(rng, "Pb", 12);
                d1 = Random(rng, "Pa", 12) + "\n" + p2;
                d5 = p2 + "\n" + Random(rng, "Pc", 12);
                overlap = d1 + "\n" + d5.Split('\n')[1];
                relation = "same-secret-overlap";
                break;
            case 18: d5 = Random(rng, "De", 14); relation = "same-secret-disjoint"; break;
            default: relation = "none"; break;
        }
        // The value each relation is about, and the text that places it (picked first: the pool is used from its end).
        var (relationValue, forced) = relation switch
        {
            "y-is-entry" or "x-and-z" or "space" or "previous-is-entry" or "trailing-lf" or "break-break" or "break-space-break"
                or "leading-break" => (d1, d1),
            "y-holds-entry" => (d1, vy),
            "straddle-prose" or "straddle-comment" or "overlapping-multi" => (d2, overlap),
            "y-is-multi" or "multi-m-and-z" => (dm, dm),
            "same-secret-inside" => (d5, d1),
            "same-secret-overlap" => (d5, overlap),
            "same-secret-disjoint" => (d5, d5),
            _ => ((string?)null, (string?)null),
        };
        List<(string, string)> values =
            [("x", vx), ("x:previous", vp), ("y", vy), ("x:discarded", d1), ("z:discarded", d2), ("w:discarded", d3), ("m:discarded", dm)];
        if (d5 is not null)
            values.Add(("x:discarded", d5));
        // A same-secret overlap is placed only as one text (its two values are never placed apart).
        List<string> pool = relation == "same-secret-overlap"
            ? [vx, vp, vy, d2, d3, dm, "Pa" + Random(rng, "", 14)]
            : [vx, vp, vy, d1, d2, d3, dm, B64(d1), B64(d2), "Pa" + Random(rng, "", 14)];
        if (relation == "same-secret-disjoint")
            pool.Add(d5!);
        if (overlap is not null)
            pool.Add(overlap);
        pool = [.. pool.Distinct().OrderBy(_ => rng.Next())];
        if (forced is not null)
        {
            pool.Remove(forced);
            pool.Add(forced);
        }

        List<Line> lines = [];
        var count = rng.Next(1, 5);
        for (var k = 0; k < count && pool.Count > 0; k++)
        {
            var p = pool[^1];
            pool.RemoveAt(pool.Count - 1);
            var multi = p.Contains('\n');
            // A value whose only line break is its last is placed as a block, or as a line (its break the line's own).
            var trailing = multi && p.IndexOf('\n') == p.Length - 1;
            var template = trailing ? new[] { 1, 7 }[rng.Next(2)] : multi ? new[] { 1, 2, 3, 7 }[rng.Next(4)] : rng.Next(1, 10);
            // Two values of one secret on one line would be two reports of one token there; disjoint ones get lines of their own.
            if (template == 9 && relation == "same-secret-disjoint")
                template = 1;
            var shape = multi && template != 7 ? "multi-line" : null;
            switch (template)
            {
                case 1 when trailing: lines.Add(new($"k{k}: {p[..^1]}", "value")); break;
                case 1: lines.Add(new($"k{k}: {(multi ? "\"" + p + "\"" : p)}", shape ?? "value")); break;
                case 2: lines.Add(new($"k{k}: \"{p}\"", shape ?? "quoted")); break;
                case 3: lines.Add(new($"say {p} here", shape ?? "prose")); break;
                case 4: lines.Add(new($"ab{p}cd", "in-word")); break;
                case 5: lines.Add(new($"K{k}={p}", "env")); break;
                case 6: lines.Add(new($"k{k}: {p} # note", "comment")); break;
                case 7:
                    var content = string.Join("\n", p.TrimEnd('\n').Split('\n').Select(l => "  " + l));
                    var chomp = trailing ? "" : new[] { "", "-", "+" }[rng.Next(3)];
                    lines.Add(new($"b{k}: |{chomp}\n{content}", trailing ? "block-trailing-lf" : multi ? "block-multi-line" : "block",
                        multi && !trailing ? p : null));
                    break;
                case 8:
                    // A replaced value, then a deeper-indented base64-looking continuation line (T63) when p looks like one.
                    lines.Add(p.Length >= 16 && p.All(char.IsLetterOrDigit)
                        ? new($"k{k}: {vx}\n    {p}", "continuation")
                        : new($"k{k}: {p}", "value"));
                    break;
                default:
                    var q = pool.Count > 0 ? pool[^1] : vx;
                    if (relation == "same-secret-disjoint" && (q == d1 || q == d5))
                        q = vx;
                    if (pool.Count > 0 && !q.Contains('\n'))
                        pool.RemoveAt(pool.Count - 1);
                    lines.Add(q.Contains('\n') ? new($"k{k}: {p}", "value") : new($"k{k}: {p} # {q}", "two-values"));
                    break;
            }
        }
        return new Case(values, lines, relation, relationValue);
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

    /// <summary>The first broken rule (null: none), how many occurrences were checked, and the shape of each.</summary>
    private static (string? Failure, int Checked, List<(string Shape, string Value)> Judged) Check(Case @case, FingerprintKeys keys)
    {
        var content = @case.Render();
        List<string> shapeOfLine = [""];
        foreach (var line in @case.Lines)
            shapeOfLine.AddRange(Enumerable.Repeat(line.Shape, line.Text.Split('\n').Length));
        List<(string Shape, string Value)> shapes = [];
        List<(string, bool, FingerprintSet)> sets = [];
        foreach (var (token, value) in @case.Values)
        {
            var previous = token.EndsWith(SecretsDb.PreviousSuffix, StringComparison.Ordinal);
            sets.Add((previous ? token[..^SecretsDb.PreviousSuffix.Length] : token, previous, Fingerprinter.Compute(Encoding.UTF8.GetBytes(value), keys)));
        }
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
                (first, last, placed, shortInWord) = (keyLine + 1, keyLine + value.Split('\n').Length,
                    value.Split('\n').MaxBy(static l => l.Length)!, false);
            }
            else
                continue; // not placed, or placed more than once: no single occurrence to judge

            var third = Math.Max(4, placed.Length / 3);
            var survived = outputText.Contains(placed[..Math.Min(third, placed.Length)], StringComparison.Ordinal)
                || outputText.Contains(placed[^Math.Min(third, placed.Length)..], StringComparison.Ordinal);
            List<(string Token, string Reason, int First, int Last)> reports =
            [
                // A report is the placement's when its lines nest with the placement's (one inside the other): a value of
                // the same token on lines that only overlap (two values of one secret, code review t4r3) is another's.
                .. report.Skipped.Where(s => group.Contains(s.Token)
                        && ((first <= s.FirstLine && s.LastLine <= last) || (s.FirstLine <= first && last <= s.LastLine)))
                    .Select(s => (s.Token, s.Reason.ToString(), s.FirstLine, s.LastLine)),
                .. report.Unreplaced.Where(u => group.Contains(u.Token) && first <= u.LineNumber && u.LineNumber <= last)
                    .Select(u => (u.Token, "Unreplaced", u.LineNumber, u.LineNumber)),
            ];
            var described = $"value {Escape(value)} of {string.Join("/", group.Order(StringComparer.Ordinal))} on lines {first}-{last} " +
                $"(survived: {survived}) got [{string.Join(", ", reports.Select(r => $"{r.Token}:{r.Reason}"))}]";
            checkedCount++;
            shapes.Add((shapeOfLine[first], value));
            if (shortInWord || !survived)
            {
                if (reports.Count != 0)
                    return ($"{described}, expected none ({(shortInWord ? "a short value inside a word is no occurrence" : "the value is gone")})", checkedCount, shapes);
                continue;
            }
            // T63 names every token on a continuation line it keeps: one report per token, at least one (GLM t4r1 M6: only
            // T63's own reason, not T22's InBlockScalar).
            var continuation = reports.Count > 0 && reports.All(r => r.Reason is nameof(SkippedReason.ContinuationLine));
            // No same-token double is allowed any more: controller ruling (T60 Task 4 r3), a token's line hit inside its own
            // reported multi-line occurrence is folded into it, so "never two" holds literally.
            if (continuation ? reports.Select(r => r.Token).Distinct().Count() != reports.Count : reports.Count != 1)
                return ($"{described}, expected exactly one", checkedCount, shapes);
        }
        return (null, checkedCount, shapes);
    }
}
