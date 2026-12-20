using System.Diagnostics;
using TswapCore.Extract;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 2's proof pipelines: test-only pipelines that wrap today's and alter its result, so the harness
/// can be seen to fail. <see cref="CellFlip"/> flips one scalar's cell (the first converted value carrying the sentinel:
/// suspicious instead); <see cref="OverlapSwap"/> swaps the outcomes of two overlapping cases (a value hit by both K and
/// entropy, with no row, gets entropy's suspicious cell instead of K's converted one).
/// </summary>
internal sealed class PlantedPipeline(string name, Func<ExtractScan.ScalarJudgement, bool> target, bool all) : IDecisionPipeline
{
    public static PlantedPipeline CellFlip { get; } = new("cell-flip", j => !j.Scalar.IsKey && j.Judgement.Action is ItemAction.Converted
        && Sentinel.Carries(j.Scalar.Value), all: false);

    public static PlantedPipeline OverlapSwap { get; } = new("overlap-swap", j => !j.Scalar.IsKey && j.Judgement.Row is TableRow.None
        && j.Judgement.Hits.HasFlag(RuleHits.K) && j.Judgement.Hits.HasFlag(RuleHits.Entropy) && j.Judgement.Action is ItemAction.Converted, all: true);

    public string Name => name;

    public PipelineOutcome Run(ExtractRequest request)
    {
        var outcome = TodayPipeline.Instance.Run(request);
        if (outcome.Result is not { } result)
            return outcome;
        var changed = new HashSet<object>(ReferenceEqualityComparer.Instance);
        foreach (var j in outcome.Judged.SelectMany(f => f.Scalars).Where(j => !j.MemberOnly))
        {
            if (!target(j))
                continue;
            j.Judgement = j.Judgement with { Cell = TableCell.Suspicious, Action = ItemAction.Suspicious, Reason = null };
            changed.Add(j.Scalar);
            if (!all)
                break;
        }
        var items = result.Items.Select(i => i.Scalar is { } s && changed.Contains(s) && i.Reason is not ItemReasons.Elsewhere
            ? i with { Judgement = i.Judgement with { Cell = TableCell.Suspicious, Action = ItemAction.Suspicious, Reason = null } }
            : i).ToList();
        return outcome with { Result = result with { Items = items } };
    }
}

/// <summary>
/// Brief B6a (#580), item 2: the differential harness, today's pipeline against the frozen copy of it (brief B6b-1; B6b-2
/// plugs in the table), and its proof: a planted change fails with a shrunk run naming the differing location.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class DifferentialTests(ITestOutputHelper output)
{
    private static bool Unix => !OperatingSystem.IsWindows();

    internal static IEnumerable<GenRun> Corpus() => Corpus(Unix);

    /// <summary>The corpus as the generator makes it on Unix (with --convert by full location) or off it (without).</summary>
    internal static IEnumerable<GenRun> Corpus(bool unix) =>
        RunGenerator.Systematic().Concat(Enumerable.Range(0, GenBudget.RandomRuns).Select(k => RunGenerator.Random(GenBudget.Seed(k), unix)));

    /// <summary>
    /// Brief B6b-1 (#580), item 2: the frozen copy of today's decision path against the live one: every generated run
    /// projects the same (and its --json on a sample). It replaces B6a's today-against-today, with the same corpus and budget.
    /// </summary>
    [Fact]
    public void FrozenAgainstToday_ProjectsTheSameOnEveryRun() => FrozenAgainstToday(Corpus(), Unix ? "Unix" : "off Unix");

    /// <summary>The same on the off-Unix corpus (no --convert by full location), run here so Unix legs prove it too.</summary>
    [UnixFact("off Unix, Corpus() already is the off-Unix corpus, which FrozenAgainstToday_ProjectsTheSameOnEveryRun runs")]
    public void FrozenAgainstToday_OffUnixCorpus_ProjectsTheSameOnEveryRun() => FrozenAgainstToday(Corpus(unix: false), "off Unix");

    private void FrozenAgainstToday(IEnumerable<GenRun> corpus, string which)
    {
        var watch = Stopwatch.StartNew();
        var failure = Differential.Corpus(TodayPipeline.Instance, FrozenPipeline.Instance, corpus, out var runs);
        output.WriteLine($"differential ({which}): {runs} runs (each scanned twice, --json on every {Differential.JsonEvery}th) in {watch.Elapsed.TotalSeconds:F1} s");
        Assert.True(failure is null, failure);
    }

    /// <summary>A planted cell flip fails: a shrunk run, the differing location named (its file, document, key path, ordinal).</summary>
    [Fact]
    public void APlantedCellFlip_Fails_WithAShrunkRun_NamingTheLocation() => Planted(PlantedPipeline.CellFlip);

    /// <summary>A planted swap of two overlapping cases' outcomes (K with entropy) fails the same way.</summary>
    [Fact]
    public void APlantedOverlapSwap_Fails_WithAShrunkRun_NamingTheLocation() => Planted(PlantedPipeline.OverlapSwap);

    private void Planted(IDecisionPipeline planted)
    {
        var failure = Differential.Corpus(TodayPipeline.Instance, planted, Corpus(), out var runs);
        Assert.True(failure is not null, $"{planted.Name}: the differential passed {runs} runs");
        output.WriteLine(failure);
        Assert.Contains("(seed ", failure, StringComparison.Ordinal);
        // Shrunk: one file, one document, no vault, no choice.
        var shrunkRun = failure[..failure.IndexOf("--- differing locations ---", StringComparison.Ordinal)];
        Assert.Equal(1, CountOf(shrunkRun, "--- file "));
        Assert.DoesNotContain("\n---\n", shrunkRun, StringComparison.Ordinal);
        Assert.Contains("--- vault ---\n--- convert: none", shrunkRun, StringComparison.Ordinal);
        // The differing location is the planted scalar's (its file, document 1, key path, ordinal 1), converted on one side
        // and suspicious on the other; both sides' projections follow.
        var located = failure.Split('\n').SkipWhile(l => l != "--- differing locations ---").Skip(1).TakeWhile(l => !l.StartsWith("--- ", StringComparison.Ordinal))
            .Where(l => l.StartsWith("judged ", StringComparison.Ordinal)).ToList();
        Assert.True(located.Count == 1, "one judged location differs:\n" + string.Join("\n", located));
        Assert.Matches(@"^judged (a|f[0-9])\.[a-z]+\|d1\|[^|]+\|#1: hits=[^|]*action=Converted[^|]*\| hits=[^|]*action=Suspicious", located[0]);
        Assert.Contains("--- today's projection ---", failure, StringComparison.Ordinal);
        Assert.Contains($"--- {planted.Name}'s projection ---", failure, StringComparison.Ordinal);
    }

    /// <summary>
    /// Brief B6b-2 (#580): the failure report names, under each differing location, the live side's deciding rows (the cell
    /// row and the override row of each recorded decision), on a line of its own: not a <c>judged </c> line, not a
    /// <c>--- </c> marker, and never in either side's projection.
    /// </summary>
    [Fact]
    public void APlantedCellFlip_Fails_NamingTheLiveSidesDecidingRows()
    {
        var failure = Differential.Corpus(TodayPipeline.Instance, PlantedPipeline.CellFlip, Corpus(), out var runs);
        Assert.True(failure is not null, $"cell-flip: the differential passed {runs} runs");
        var section = failure.Split('\n').SkipWhile(l => l != "--- differing locations ---").Skip(1)
            .TakeWhile(l => !l.StartsWith("--- ", StringComparison.Ordinal)).ToList();
        var judged = section.FindIndex(l => l.StartsWith("judged ", StringComparison.Ordinal));
        Assert.True(judged >= 0 && judged + 1 < section.Count, "a judged location, then its rows:\n" + string.Join("\n", section));
        Assert.Matches(@"^    today's deciding rows: cell\.[a-z-]+\.[a-z-]+ override\.[a-z.-]+(; then (cell\.[a-z-]+\.[a-z-]+|no cell) override\.[a-z.-]+)*$",
            section[judged + 1]);
        var projections = failure[failure.IndexOf("--- today's projection ---", StringComparison.Ordinal)..];
        Assert.DoesNotContain("override.", projections, StringComparison.Ordinal);
        Assert.DoesNotContain("deciding rows", projections, StringComparison.Ordinal);
    }

    private static int CountOf(string text, string part)
    {
        var n = 0;
        for (var i = text.IndexOf(part, StringComparison.Ordinal); i >= 0; i = text.IndexOf(part, i + part.Length, StringComparison.Ordinal))
            n++;
        return n;
    }
}
