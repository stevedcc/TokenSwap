using System.Diagnostics;
using SecretLocator;
using TswapCore.Extract;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// On every generated run, the judgement <see cref="ExtractScan.JudgedForTests"/> hands out for a value scalar is one
/// <see cref="Detection.Decide"/> makes of it for some facts of the run: no pass of tswap's changes a judgement by hand. An
/// embedded configuration block's is the one exception (pass 7, outside the table). That each decision is the table's first
/// matching row and its output is the library's own test (SecretLocator.Tests, DecisionRowTests); that <c>-v</c> names the
/// facts and row that decided is <see cref="DeciderPropertyTests"/>.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class DecisionRowTests(ITestOutputHelper output)
{
    private static readonly RunFacts[] Runs =
        [.. Enumerable.Range(0, 1 << Enum.GetValues<RunFacts>().Count(f => f is not RunFacts.None)).Select(i => (RunFacts)i)];

    private static bool IsADecision(ExtractScan.ScalarJudgement j) =>
        Runs.Any(run => Equals(Detection.Decide(j.Scalar, j.Context!, j.Rules, false, run).Judgement, j.Judgement)
            || Equals(Detection.Decide(j.Scalar, j.Context!, j.Rules, true, run).Judgement, j.Judgement));

    [Fact]
    public void EveryHandedOutJudgement_IsADecisionOfTheLibrarys()
    {
        var watch = Stopwatch.StartNew();
        var (runs, handedOut) = (0, 0);
        var failures = new List<string>();
        using var ws = new HarnessWorkspace();
        foreach (var run in RunGenerator.Corpus())
        {
            runs++;
            var m = ws.Write(run);
            using var vault = new SimVault(run.Vault);
            foreach (var j in HarnessRunner.Scan(ws, m, vault).Judged.SelectMany(f => f.Scalars).Where(j => !j.MemberOnly && !j.Scalar.IsKey))
            {
                handedOut++;
                if (j.Judgement.Reason != EmbeddedConfig.Reason && !IsADecision(j))
                    failures.Add($"{run.Label} (seed {run.Seed}): no decision gives {j.Judgement}, handed out at {j.Scalar.Line}:{j.Scalar.Column}");
            }
        }
        output.WriteLine($"decisions: {runs} runs, {handedOut} handed-out value scalars in {watch.Elapsed.TotalSeconds:F1} s");
        Assert.True(handedOut > 0, "the scans handed out no value scalar");
        Assert.True(failures.Count == 0, $"{failures.Count} judgements are no decision:\n" + string.Join("\n", failures.Take(100)));
    }
}
