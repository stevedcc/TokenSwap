using System.Diagnostics;
using TswapCore.Extract;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6b-2 (#580), item 1's property: on every generated run, each value scalar's first recorded decision (the one
/// <see cref="ExtractScan"/>'s judging pass makes; the F re-judge's second one is B6b-3's) is decided by the first override
/// row whose condition matches its recorded facts, and its judgement is that row's output. The walk here is the test's own:
/// it evaluates each row's production condition over the recorded facts, in table order, and never calls the production
/// lookup. The cell row is checked the same way: the first cell row in hit order to reach the maximum over the hits.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class DecisionRowTests(ITestOutputHelper output)
{
    /// <summary>Why <paramref name="d"/> disagrees with an independent walk of the tables, or null when it agrees.</summary>
    internal static string? Disagreement(ScalarDecision d)
    {
        DecisionTable.OverrideRow? first = null;
        foreach (var row in DecisionTable.Overrides)
        {
            if (row.Condition(d.Facts))
            {
                first = row;
                break;
            }
        }
        if (first is null)
            return $"no override row matches the facts {d.Facts}";
        if (first.Id != d.Override.Id)
            return $"recorded {d.Override.Id}, the first matching row is {first.Id} (facts {d.Facts})";
        var expected = first.Decide(d.Step4);
        if (!Equals(expected, d.Judgement))
            return $"{first.Id}'s output is {expected}, the recorded judgement is {d.Judgement} (facts {d.Facts})";
        if (d.Facts.HasFlag(ScalarFacts.HitsNone))
            return d.Cell is null && d.Step4 is null ? null : $"no hits, yet a cell row {d.Cell?.Id} or cell judgement {d.Step4}";
        if (d.Step4 is not { } step4)
            return "hits, yet no cell judgement";
        DecisionTable.CellRow? best = null;
        foreach (var cell in DecisionTable.Cells.Where(c => c.Row == step4.Row).OrderBy(c => (int)c.Hit))
            if (step4.Hits.HasFlag(cell.Hit) && (best is null || cell.Cell > best.Cell))
                best = cell;
        if (best is null || best.Id != d.Cell?.Id)
            return $"recorded cell row {d.Cell?.Id ?? "(none)"}, the first to reach the maximum is {best?.Id ?? "(none)"} ({step4})";
        return best.Cell == step4.Cell ? null : $"cell row {best.Id} gives {best.Cell}, the cell judgement has {step4.Cell}";
    }

    [Fact]
    public void EachValueScalarsFirstDecision_IsTheFirstMatchingRow_AndItsOutput()
    {
        var watch = Stopwatch.StartNew();
        var runs = 0;
        var decisions = 0;
        var byRow = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var failures = new List<string>();
        using var ws = new HarnessWorkspace();
        foreach (var run in DifferentialTests.Corpus())
        {
            runs++;
            var recorded = new List<ScalarDecision>();
            var m = ws.Write(run);
            using var vault = new SimVault(run.Vault);
            DecisionTable.DecidedForTests = recorded.Add;
            try
            {
                HarnessRunner.Scan(TodayPipeline.Instance, ws, m, vault);
            }
            finally
            {
                DecisionTable.DecidedForTests = null;
            }
            var seen = new HashSet<ScannedScalar>(ReferenceEqualityComparer.Instance);
            foreach (var d in recorded.Where(d => seen.Add(d.Scalar)))
            {
                decisions++;
                byRow[d.Override.Id] = byRow.GetValueOrDefault(d.Override.Id) + 1;
                if (Disagreement(d) is { } problem)
                    failures.Add($"{run.Label} (seed {run.Seed}): {problem}");
            }
        }
        output.WriteLine($"decision rows: {runs} runs, {decisions} first decisions in {watch.Elapsed.TotalSeconds:F1} s");
        foreach (var row in DecisionTable.Overrides)
            output.WriteLine($"  {byRow.GetValueOrDefault(row.Id)} x {row.Id}");
        Assert.True(decisions > 0, "the seam recorded no decision");
        Assert.True(failures.Count == 0, $"{failures.Count} decisions disagree:\n" + string.Join("\n", failures.Take(100)));
    }
}
