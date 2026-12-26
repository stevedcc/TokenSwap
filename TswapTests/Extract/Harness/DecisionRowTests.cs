using System.Diagnostics;
using SecretLocator;
using TswapCore.Extract;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// On every generated run, the judgement <see cref="ExtractScan.JudgedForTests"/> hands out for a value scalar, item or not,
/// is the one <see cref="Detection.Decide"/> makes of it with the run facts tswap's passes recorded for it: no pass changes a
/// judgement by hand. An
/// embedded configuration block's is the one exception (pass 7, outside the table). That each decision is the table's first
/// matching row and its output is the library's own test (SecretLocator.Tests, DecisionRowTests); that <c>-v</c> names the
/// facts and row that decided is <see cref="DeciderPropertyTests"/>.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class DecisionRowTests(ITestOutputHelper output)
{
    /// <summary>The library's decision for the scalar with the run facts its passes recorded (F is lost from a silenced judgement's hits).</summary>
    private static bool IsItsDecision(ExtractScan.ScalarJudgement j) =>
        new[] { false, true }.Any(f => Equals(Detection.Decide(j.Scalar, j.Context!, j.Rules, f, j.Run).Judgement, j.Judgement));

    [Fact]
    public void EveryHandedOutJudgement_IsTheLibrarysDecision_ForItsOwnRunFacts()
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
                if (j.Judgement.Reason != EmbeddedConfig.Reason && !IsItsDecision(j))
                    failures.Add($"{run.Label} (seed {run.Seed}): its facts ({j.Run}) don't give {j.Judgement}, handed out at {j.Scalar.Line}:{j.Scalar.Column}");
            }
        }
        output.WriteLine($"decisions: {runs} runs, {handedOut} handed-out value scalars in {watch.Elapsed.TotalSeconds:F1} s");
        Assert.True(handedOut > 0, "the scans handed out no value scalar");
        Assert.True(failures.Count == 0, $"{failures.Count} judgements are not their decision:\n" + string.Join("\n", failures.Take(100)));
    }
}
