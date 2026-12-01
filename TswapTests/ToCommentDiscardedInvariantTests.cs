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
/// reasons (which name every token on such a line). An occurrence inside another of a token it shares is answered by
/// that one's report (R26 "Once", the controller's r3 fold); a value no longer in the file (a replacement covered it
/// whole), or a short value inside a word (T30), gets none of its own. The reports judged are SetAside and the other
/// skipped reasons, and T22's unreplaced lines (which only a token sharing the value, never a <c>:discarded</c> one,
/// can carry). Two carve-outs, each narrow: a one-line placement sharing its line with another placement whose token set
/// overlaps its own only in part is not judged (whose report is whose can't be told; generated sets are equal or
/// disjoint); and (code review t4r7, Case 321) a one-line placement is not judged when a placement of an overlapping token
/// set whose lines take in its line has a survival that can't be told (some of its text's places survived, some not),
/// since how many reports that line owes can't be told either. Both are counted and capped per run (code review t4r8).
/// Blocks whose header tswap recognises but doesn't read must be reported once each, on the header line (controller
/// ruling T60 Task 4 r6), unless the r7 safety net reports a value inside the block (that report is then the one).
/// A multi-line value is placed wherever its text, its base64 or its whitespace-stripped form over several lines is in
/// the file (the last: what the safety net reads, so a value inside another in an indented block is judged too), and a
/// value's placements that overlap each other are one occurrence over their union (R26 "Once"; code review t4r9).
/// The generator is seeded (no clock, no unseeded randomness);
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
    /// <param name="Unread">
    /// Controller ruling (T60 Task 4 r6): a block whose header tswap recognises but doesn't read: expected, its warning,
    /// unless the r7 safety net reports a value inside it (that report is then the one).
    /// </param>
    private sealed record Line(string Text, string Shape, string? BlockValue = null, bool Unread = false);

    private static readonly string[] UnreadHeaders = ["|2", "|2-", "&a |", "!t |", "|  # c", ">", ">-"];

    /// <summary>Controller ruling (T60 Task 4 r7): block shapes no path reads and no header warning names (only the safety net).</summary>
    private static readonly string[] UnrecognisedShapes = ["glued", "hash-key", "compact-sibling", "comment-between"];

    /// <summary>Code review t4r1 (MiMo Finding 4): each shape and relation must be judged at least this often.</summary>
    private const int Floor = 8;

    private static readonly string[] Shapes =
        ["value", "quoted", "prose", "in-word", "env", "comment", "block", "block-multi-line", "block-trailing-lf", "continuation",
         "two-values", "multi-line", "unread-header", "unread-block", "unrecognised-block"];

    private static readonly string[] Relations =
        ["none", "y-is-entry", "y-holds-entry", "x-and-z", "straddle-prose", "straddle-comment", "y-is-multi", "space",
         "overlapping-multi", "previous-is-entry", "trailing-lf", "multi-m-and-z", "break-break", "break-space-break",
         "leading-break", "same-secret-inside", "same-secret-overlap", "same-secret-disjoint",
         "multi-and-line-apart", "multi-and-line-outside", "multi-and-line-inside", "short-multi",
         "same-secret-inside-multi", "periodic"];

    /// <summary>Code review t4r8 (GLM 6, MiMo Minor 4): the most placements each carve-out may leave unjudged, per run.</summary>
    private const int CarveOutCeiling = 25;

    [Fact]
    public void Tocomment_EveryDiscardedOccurrence_EndsInExactlyOneReport_NeverNoneNeverTwo_OverGeneratedFiles()
    {
        using var keys = FingerprintKeys.Derive(Key);
        var rng = new Random(Seed);
        var checkedOccurrences = 0;
        Dictionary<string, int> byShape = Shapes.ToDictionary(s => s, _ => 0), byRelation = Relations.ToDictionary(r => r, _ => 0);
        Dictionary<string, int> carveOuts = new() { ["~partial-token-set"] = 0, ["~unknown-survival"] = 0 };
        for (var n = 0; n < Cases; n++)
        {
            var @case = Generate(rng);
            var (failure, count, judged) = Check(@case, keys);
            foreach (var (shape, value) in judged)
            {
                if (carveOuts.ContainsKey(shape))
                {
                    carveOuts[shape]++;
                    continue;
                }
                byShape[shape]++;
                // Code review t4r2 (GLM Minor 1): a relation counts only occurrences of its own value.
                if (value.Length > 0 && (@case.RelationValue is null || value == @case.RelationValue))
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
        output.WriteLine("Carve-outs (not judged): " + string.Join(", ", carveOuts.Select(kv => $"{kv.Key[1..]} {kv.Value}")));
        // Code review t4r8: the carve-outs stay narrow: counted, with a ceiling.
        Assert.All(carveOuts, kv => Assert.True(kv.Value <= CarveOutCeiling,
            $"Carve-out '{kv.Key[1..]}' left {kv.Value} placements unjudged (ceiling {CarveOutCeiling})."));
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
        switch (rng.Next(28))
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
            // Code review t4r4 (GLM Important 1): x's secret holds a multi-line value and a one-line value, placed apart, on a
            // line of the multi-line value outside it, or inside it (the r3 fold takes in only the last).
            case 19 or 20 or 21:
                var m2 = Random(rng, "Qb", 12);
                d1 = Random(rng, "Qa", 12) + "\n" + m2;
                (d5, overlap, relation) = rng.Next(3) switch
                {
                    0 => (Random(rng, "Df", 14), null, "multi-and-line-apart"),
                    1 => (Random(rng, "Df", 14), "", "multi-and-line-outside"),
                    _ => (m2[1..11], null, "multi-and-line-inside"),
                };
                if (overlap == "")
                    overlap = d1 + " # " + d5;
                break;
            // Code review t4r8 (MiMo Important 1): a short multi-line value (under 8 characters), reported where delimited.
            case 24: d1 = Random(rng, "s", 2) + "\n" + Random(rng, "t", 2); relation = "short-multi"; break;
            // Code review t4r9 (MiMo Important 1): a multi-line value of x's secret inside another (the net's containment).
            case 25:
                var (i1, i2) = (Random(rng, "Ib", 8), Random(rng, "Ic", 8));
                d1 = Random(rng, "Ia", 8) + "\n" + i1 + "\n" + i2;
                d5 = i1[5..] + "\n" + i2[..5];
                relation = "same-secret-inside-multi";
                break;
            // Code review t4r9 (MiMo Important 1): a periodic value placed overlapping itself (the net's self-overlap).
            case 26:
                var period = Random(rng, "Pr", 8);
                d1 = period + "\n" + period;
                overlap = d1 + "\n" + period;
                relation = "periodic";
                break;
            default: relation = "none"; break;
        }
        // The value each relation is about, and the text that places it (picked first: the pool is used from its end).
        var (relationValue, forced) = relation switch
        {
            "y-is-entry" or "x-and-z" or "space" or "previous-is-entry" or "trailing-lf" or "break-break" or "break-space-break" or "short-multi"
                or "leading-break" => (d1, d1),
            "y-holds-entry" => (d1, vy),
            "straddle-prose" or "straddle-comment" or "overlapping-multi" => (d2, overlap),
            "y-is-multi" or "multi-m-and-z" => (dm, dm),
            "same-secret-inside" => (d5, d1),
            "same-secret-overlap" => (d5, overlap),
            "same-secret-disjoint" or "multi-and-line-apart" => (d5, d5),
            "multi-and-line-outside" => (d5, overlap),
            "multi-and-line-inside" or "same-secret-inside-multi" => (d5, d1),
            "periodic" => (d1, overlap),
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
        if (relation is "same-secret-disjoint" or "multi-and-line-apart")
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
            var template = trailing ? new[] { 1, 7, 7, 10 }[rng.Next(4)] : multi ? new[] { 1, 2, 3, 7, 10 }[rng.Next(5)] : rng.Next(1, 11);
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
                    // A block whose value, as YAML reads it, is p: its lines, then an empty line per trailing line break
                    // past the first, kept by `|+`; one trailing break is clip's (or `|+`'s); none, any chomping (clip adds
                    // one, which T20 allows). Code review t4r5: '|-' over a value ending in a break held another value.
                    var body = p.TrimEnd('\n');
                    var breaks = p.Length - body.Length;
                    var content = string.Join("\n", body.Split('\n').Select(l => "  " + l).Concat(Enumerable.Repeat("", Math.Max(0, breaks - 1))));
                    var chomp = breaks switch { 0 => new[] { "", "-", "+" }[rng.Next(3)], 1 => new[] { "", "+" }[rng.Next(2)], _ => "+" };
                    lines.Add(new($"b{k}: |{chomp}\n{content}", trailing ? "block-trailing-lf" : multi ? "block-multi-line" : "block",
                        multi && !trailing ? p : null));
                    break;
                case 10:
                    // Controller ruling (T60 Task 4 r6): a block scalar whose header tswap doesn't read, or a bare '- |'; and
                    // (r7) shapes no header warning names: a comment glued to the header, a key holding '#', a compact
                    // sequence entry with a sibling key, a comment line between the indentations. A multi-line value with
                    // text on its first and last lines is judged there (the safety net's report covers those lines).
                    var judged = multi && p[0] != '\n' && p[^1] != '\n';
                    if (rng.Next(2) == 0)
                    {
                        var lines10 = string.Join("\n", p.TrimEnd('\n').Split('\n').Select(l => "  " + l));
                        var header = rng.Next(UnreadHeaders.Length + 1) is var h && h == UnreadHeaders.Length ? "- |" : $"u{k}: {UnreadHeaders[h]}";
                        lines.Add(new($"{header}\n{lines10}", "unread-block", judged ? p : null, Unread: true));
                    }
                    else
                    {
                        var form = UnrecognisedShapes[rng.Next(UnrecognisedShapes.Length)];
                        var deep = form == "compact-sibling" ? "      " : form == "comment-between" ? "    " : "  ";
                        var body10 = string.Join("\n", p.TrimEnd('\n').Split('\n').Select(l => deep + l));
                        lines.Add(new(form switch
                        {
                            "glued" => $"g{k}: |#c\n{body10}",
                            "hash-key" => $"h#{k}: |\n{body10}",
                            "compact-sibling" => $"l{k}:\n  - e: |\n{body10}\n    sib: s",
                            _ => $"c{k}: |\n{body10}\n  # note",
                        }, "unrecognised-block", judged ? p : null));
                    }
                    break;
                case 8:
                    // A replaced value, then a deeper-indented base64-looking continuation line (T63) when p looks like one.
                    lines.Add(p.Length >= 16 && p.All(char.IsLetterOrDigit)
                        ? new($"k{k}: {vx}\n    {p}", "continuation")
                        : new($"k{k}: {p}", "value"));
                    break;
                default:
                    var q = pool.Count > 0 ? pool[^1] : vx;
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

    /// <summary>The 1-based number of <paramref name="line"/>'s first line in the file.</summary>
    private static int LineNumberOf(Case @case, Line line)
    {
        var number = 1;
        foreach (var l in @case.Lines)
        {
            if (ReferenceEquals(l, line))
                return number;
            number += l.Text.Split('\n').Length;
        }
        throw new InvalidOperationException("not a line of the case");
    }

    /// <summary>A placement of a value a merge set aside: where it is, and whether it survived (null: can't be told).</summary>
    private sealed record Placement(string Value, HashSet<string> Group, int Start, int End, int First, int Last, bool ShortInWord, bool? Survived);

    /// <summary>The text without the whitespace the stripped variant removes (CR, LF, space, tab).</summary>
    private static string Stripped(string text) => string.Concat(text.Where(static c => c is not ('\r' or '\n' or ' ' or '\t')));

    /// <summary>The stripped text and, for each of its characters, the raw position it came from.</summary>
    private static (string View, List<int> Raw) StrippedView(string text)
    {
        List<int> raw = [];
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] is not ('\r' or '\n' or ' ' or '\t'))
                raw.Add(i);
        }
        return (string.Concat(raw.Select(i => text[i])), raw);
    }

    /// <summary>How many times <paramref name="part"/> is in <paramref name="within"/>, overlaps included.</summary>
    private static int Count(string within, string part)
    {
        var n = 0;
        for (var at = within.IndexOf(part, StringComparison.Ordinal); at >= 0; at = within.IndexOf(part, at + 1, StringComparison.Ordinal))
            n++;
        return n;
    }

    /// <summary>How many times the first or the last third of <paramref name="text"/> is in <paramref name="within"/> (the larger).</summary>
    private static int Survivors(string text, string within)
    {
        var third = Math.Min(Math.Max(4, text.Length / 3), text.Length);
        static int Count(string within, string part)
        {
            var n = 0;
            for (var at = within.IndexOf(part, StringComparison.Ordinal); at >= 0; at = within.IndexOf(part, at + 1, StringComparison.Ordinal))
                n++;
            return n;
        }
        return Math.Max(Count(within, text[..third]), Count(within, text[^third..]));
    }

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

        // Every placement of every value a merge set aside: each place its text (or its base64) is in the file, and each
        // block placed with it as content. Code review t4r4 (GLM): a value placed more than once is judged too.
        List<Placement> placements = [];
        foreach (var value in @case.Values.Where(v => v.Token.EndsWith(SecretsDb.DiscardedSuffix, StringComparison.Ordinal)).Select(v => v.Value).Distinct())
        {
            var group = @case.Values.Where(v => v.Value == value).Select(v => v.Token).ToHashSet(StringComparer.Ordinal);
            foreach (var text in new[] { value, B64(value) }.Distinct())
            {
                List<int> starts = [];
                for (var at = content.IndexOf(text, StringComparison.Ordinal); at >= 0; at = content.IndexOf(text, at + 1, StringComparison.Ordinal))
                    starts.Add(at);
                // Survival by the text's first and last thirds: all its placements, none, or (mixed) not judged.
                var placedCount = Survivors(text, content);
                var survivors = Survivors(text, outputText);
                foreach (var at in starts)
                    placements.Add(new(value, group, at, at + text.Length, LineOf(at), LineOf(at + text.Length - 1),
                        text.Length < Validation.ShortValueLength && !TokenBoundary.IsDelimited(content, at, text.Length),
                        survivors == 0 ? false : survivors >= placedCount ? true : null));
            }
            // Code review t4r9 (MiMo Important 1): a multi-line value is also in the file wherever its whitespace-stripped
            // form is, over several lines (indented in a block, or overlapping itself): the places the safety net reads.
            if (value.Contains('\n') && Stripped(value) is { Length: > 0 } strippedValue)
            {
                var (view, raw) = StrippedView(content);
                var placedCount = Count(view, strippedValue);
                var survivors = Count(StrippedView(outputText).View, strippedValue);
                for (var at = view.IndexOf(strippedValue, StringComparison.Ordinal); at >= 0; at = view.IndexOf(strippedValue, at + 1, StringComparison.Ordinal))
                {
                    var (start, end) = (raw[at], raw[at + strippedValue.Length - 1] + 1);
                    var (first, last) = (LineOf(start), LineOf(end - 1));
                    if (first == last || placements.Exists(q => q.Value == value && q.First == first && q.Last == last))
                        continue;
                    placements.Add(new(value, group, start, end, first, last,
                        strippedValue.Length < Validation.ShortValueLength && !TokenBoundary.IsDelimited(content, start, end - start),
                        survivors == 0 ? false : survivors >= placedCount ? true : null));
                }
            }
            foreach (var block in @case.Lines.Where(l => l.BlockValue == value))
            {
                var keyLine = LineOf(content.IndexOf(block.Text, StringComparison.Ordinal));
                // The content lines the generator wrote (code review t4r4, GLM Minor 1, MiMo Minor 1), not the value's.
                var (first, last) = (keyLine + 1, keyLine + block.Text.Split('\n').Length - 1);
                if (block.Shape is "unread-block" or "unrecognised-block")
                {
                    // Code review t4r7: the value's own lines in the block (a header or a sibling line may surround them).
                    var textLines = block.Text.Split('\n');
                    var valueLines = value.Split('\n');
                    var own = Array.FindIndex(textLines, l => l.Trim() == valueLines[0]);
                    if (own < 0)
                        throw new InvalidOperationException($"the generator placed a block without its value's first line: {Escape(block.Text)}");
                    (first, last) = (keyLine + own, keyLine + own + valueLines.Length - 1);
                }
                var longest = value.Split('\n').MaxBy(static l => l.Length)!;
                placements.Add(new(value, group, lineStarts[first - 1], last < lineStarts.Count ? lineStarts[last] : content.Length, first, last,
                    false, Survivors(longest, outputText) > 0));
            }
        }

        // Code review t4r9 (MiMo Important 1): one text overlapping itself is one occurrence over the union (R26 "Once"), so
        // its overlapping placements are judged as one.
        foreach (var value in placements.Select(static q => q.Value).Distinct().ToList())
        {
            var mine = placements.Where(q => q.Value == value).OrderBy(static q => q.Start).ToList();
            for (var i = 0; i + 1 < mine.Count; i++)
            {
                var (a, b) = (mine[i], mine[i + 1]);
                if (b.Start >= a.End || b.End <= a.End || b.Start == a.Start)
                    continue;
                var union = a with
                {
                    End = b.End, Last = b.Last, ShortInWord = a.ShortInWord && b.ShortInWord,
                    Survived = a.Survived == b.Survived ? a.Survived : null,
                };
                placements.Remove(a);
                placements[placements.IndexOf(b)] = union;
                mine[i + 1] = union;
            }
        }
        var checkedCount = 0;
        bool Contributes(Placement q) => q.Survived == true && !q.ShortInWord;
        bool Contains(Placement outer, Placement inner) =>
            !ReferenceEquals(outer, inner) && outer.Group.Overlaps(inner.Group) && outer.Start <= inner.Start && inner.End <= outer.End
            && (outer.End - outer.Start > inner.End - inner.Start || outer.Start < inner.Start);
        // A placement owns a report when it contributes one and no contributing placement of a shared token contains it
        // (that one's report covers it: the folds of R26 "Once" and the controller's r3 ruling).
        bool Owns(Placement q) => Contributes(q) && !placements.Exists(o => Contributes(o) && Contains(o, q));
        // Controller ruling (T60 Task 4 r6): every block whose header tswap doesn't read is reported once, on its header
        // line, and no other line gets that report.
        List<int> unreadHeaders = [];
        var headerLine = 1;
        foreach (var line in @case.Lines)
        {
            if (line.Unread)
                unreadHeaders.Add(headerLine);
            headerLine += line.Text.Split('\n').Length;
        }
        // Controller ruling r7: a header whose block holds a safety-net report gets that report instead.
        var netReports = report.Skipped.Where(r => r.Reason == SkippedReason.UnconvertedValue).ToList();
        unreadHeaders = [.. unreadHeaders.Where(hl => !netReports.Exists(r => r.FirstLine > hl
            && r.LastLine <= hl + @case.Lines.First(l => l.Unread && LineNumberOf(@case, l) == hl).Text.Split('\n').Length - 1))];
        var unreadReports = report.Skipped.Where(r => r.Reason == SkippedReason.UnreadBlockHeader).Select(r => r.FirstLine).ToList();
        if (!unreadReports.Order().SequenceEqual(unreadHeaders))
            return ($"blocks with a header tswap doesn't read at lines [{string.Join(", ", unreadHeaders)}], reported at " +
                $"[{string.Join(", ", unreadReports)}]", checkedCount, shapes);
        shapes.AddRange(unreadHeaders.Select(_ => ("unread-header", "")));
        foreach (var p in placements)
        {
            if (p.Survived is null)
                continue; // some of a text's placements are gone and some not: no telling which
            var multi = p.First < p.Last;
            // The reports that answer for this placement: of a token holding its value, over all its lines. A report over
            // several lines answers for a one-line placement only when a multi-line placement it covers contains it.
            List<(string Token, string Reason, int First, int Last)> reports =
            [
                .. report.Skipped.Where(r => p.Group.Contains(r.Token) && r.FirstLine <= p.First && p.Last <= r.LastLine
                        && (multi || r.FirstLine == r.LastLine
                            || placements.Exists(q => q.First < q.Last && q.Group.Contains(r.Token) && q.Start <= p.Start && p.End <= q.End
                                                      && r.FirstLine <= q.First && q.Last <= r.LastLine)))
                    .Select(r => (r.Token, r.Reason.ToString(), r.FirstLine, r.LastLine)),
                .. report.Unreplaced.Where(u => p.Group.Contains(u.Token) && p.First <= u.LineNumber && u.LineNumber <= p.Last)
                    .Select(u => (u.Token, "Unreplaced", u.LineNumber, u.LineNumber)),
            ];
            // The reports expected there: this placement's (or its container's), and on its one line those of the other
            // placements of the same token set that own one (two values of one secret side by side stay two).
            var owners = placements.Where(q => Owns(q) && (ReferenceEquals(q, p) || Contains(q, p)
                || (!multi && q.First == p.First && q.Last == p.Last && !Contains(p, q) && q.Group.SetEquals(p.Group)))).ToList();
            if (!multi && placements.Exists(q => !ReferenceEquals(q, p) && Owns(q) && q.First == p.First && q.Last == p.Last
                    && q.Group.Overlaps(p.Group) && !q.Group.SetEquals(p.Group)))
            {
                shapes.Add(("~partial-token-set", ""));
                continue; // tokens shared only in part on one line: whose report is whose can't be told
            }
            // A placement of an overlapping token set whose lines take in this placement's line, with a survival that can't
            // be told: how many reports the line owes can't be told either.
            if (!multi && placements.Exists(q => !ReferenceEquals(q, p) && q.Survived is null && q.First <= p.First && p.First <= q.Last
                    && q.Group.Overlaps(p.Group)))
            {
                shapes.Add(("~unknown-survival", ""));
                continue;
            }
            var expected = owners.Count;
            var described = $"value {Escape(p.Value)} of {string.Join("/", p.Group.Order(StringComparer.Ordinal))} on lines {p.First}-{p.Last} " +
                $"(survived: {p.Survived}, expected {expected}) got [{string.Join(", ", reports.Select(r => $"{r.Token}:{r.Reason}({r.First}-{r.Last})"))}]";
            checkedCount++;
            shapes.Add((shapeOfLine[p.First], p.Value));
            // T63 names every token on a continuation line it keeps: one report per token, at least one (GLM t4r1 M6: only
            // T63's own reason, not T22's InBlockScalar).
            var continuation = expected > 0 && reports.Count > 0 && reports.All(r => r.Reason is nameof(SkippedReason.ContinuationLine));
            // No same-token double: controller ruling (T60 Task 4 r3), so "never two" holds literally.
            if (continuation ? reports.Select(r => r.Token).Distinct().Count() != reports.Count : reports.Count != expected)
                return ($"{described}, expected {expected}", checkedCount, shapes);
        }
        return (null, checkedCount, shapes);
    }
}
