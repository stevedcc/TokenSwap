using System.Diagnostics;
using TswapCore.Extract;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6b-2 (#580), item 1's property, extended by brief B6b-3 (#580), item 1: on every generated run, every recorded
/// decision of a value scalar (the judging pass's, the F re-judge's and each pass's re-lookup: revived, chosen, chosen
/// suggestion, env name) is decided by the first override row whose condition matches its recorded facts and run facts,
/// and its judgement is that row's output; and each value scalar's last recorded decision gives the judgement
/// <see cref="ExtractScan.JudgedForTests"/> hands out for it. The walk here is the test's own: it evaluates each row's
/// production condition over the recorded facts, in table order, and never calls the production lookup. The cell row is
/// checked the same way: the chosen cell row of the judgement's row when a <see cref="RuleHits.Chosen"/> hit is present,
/// else the first cell row in hit order to reach the maximum over the hits.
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
            if (row.Condition(d.Facts, d.Run))
            {
                first = row;
                break;
            }
        }
        if (first is null)
            return $"no override row matches the facts {d.Facts}; {d.Run}";
        if (first.Id != d.Override.Id)
            return $"recorded {d.Override.Id}, the first matching row is {first.Id} (facts {d.Facts}; {d.Run})";
        var expected = first.Decide(d.Step4);
        if (!Equals(expected, d.Judgement))
            return $"{first.Id}'s output is {expected}, the recorded judgement is {d.Judgement} (facts {d.Facts}; {d.Run})";
        if (d.Facts.HasFlag(ScalarFacts.HitsNone))
            return d.Cell is null && d.Step4 is null ? null : $"no hits, yet a cell row {d.Cell?.Id} or cell judgement {d.Step4}";
        if (d.Step4 is not { } step4)
            return "hits, yet no cell judgement";
        DecisionTable.CellRow? best = null;
        if (step4.Hits.HasFlag(RuleHits.Chosen))
            best = DecisionTable.Cells.Single(c => c.Row == step4.Row && c.Hit is RuleHits.Chosen);
        else
            foreach (var cell in DecisionTable.Cells.Where(c => c.Row == step4.Row).OrderBy(c => (int)c.Hit))
                if (step4.Hits.HasFlag(cell.Hit) && (best is null || cell.Cell > best.Cell))
                    best = cell;
        if (best is null || best.Id != d.Cell?.Id)
            return $"recorded cell row {d.Cell?.Id ?? "(none)"}, the expected one is {best?.Id ?? "(none)"} ({step4})";
        return best.Cell == step4.Cell ? null : $"cell row {best.Id} gives {best.Cell}, the cell judgement has {step4.Cell}";
    }

    [Fact]
    public void EveryValueScalarDecision_IsTheFirstMatchingRow_AndItsOutput_AndTheLastIsTheHandedOutJudgement()
    {
        var watch = Stopwatch.StartNew();
        var runs = 0;
        var decisions = 0;
        var handedOut = 0;
        var byRow = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var byRun = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var failures = new List<string>();
        using var ws = new HarnessWorkspace();
        foreach (var run in DifferentialTests.Corpus())
        {
            runs++;
            var recorded = new List<ScalarDecision>();
            var m = ws.Write(run);
            using var vault = new SimVault(run.Vault);
            PipelineOutcome outcome;
            DecisionTable.DecidedForTests = recorded.Add;
            try
            {
                outcome = HarnessRunner.Scan(TodayPipeline.Instance, ws, m, vault);
            }
            finally
            {
                DecisionTable.DecidedForTests = null;
            }
            var last = new Dictionary<ScannedScalar, ScalarDecision>(ReferenceEqualityComparer.Instance);
            foreach (var d in recorded)
            {
                decisions++;
                byRow[d.Override.Id] = byRow.GetValueOrDefault(d.Override.Id) + 1;
                byRun[d.Run.ToString()] = byRun.GetValueOrDefault(d.Run.ToString()) + 1;
                if (Disagreement(d) is { } problem)
                    failures.Add($"{run.Label} (seed {run.Seed}): {problem}");
                last[d.Scalar] = d;
            }
            // The last decision of each value scalar the scan hands out is its judgement there, except an embedded
            // configuration block's (pass 7, outside the table: a new judgement replaces the table's).
            foreach (var j in outcome.Judged.SelectMany(f => f.Scalars).Where(j => !j.MemberOnly && !j.Scalar.IsKey))
            {
                handedOut++;
                if (!last.TryGetValue(j.Scalar, out var d))
                    failures.Add($"{run.Label} (seed {run.Seed}): a value scalar at {j.Scalar.Line}:{j.Scalar.Column} has no recorded decision");
                else if (j.Judgement.Reason != EmbeddedConfig.Reason && !Equals(d.Judgement, j.Judgement))
                    failures.Add($"{run.Label} (seed {run.Seed}): the last decision {d} gives {d.Judgement}, the handed-out judgement is {j.Judgement}");
            }
        }
        output.WriteLine($"decision rows: {runs} runs, {decisions} decisions ({handedOut} handed-out value scalars) in {watch.Elapsed.TotalSeconds:F1} s");
        foreach (var row in DecisionTable.Overrides)
            output.WriteLine($"  {byRow.GetValueOrDefault(row.Id)} x {row.Id}");
        foreach (var (facts, n) in byRun)
            output.WriteLine($"  {n} x run facts {facts}");
        Assert.True(decisions > 0, "the seam recorded no decision");
        Assert.True(failures.Count == 0, $"{failures.Count} decisions disagree:\n" + string.Join("\n", failures.Take(100)));
    }
}
