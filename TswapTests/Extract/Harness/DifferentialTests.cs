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

    /// <summary>
    /// Brief B6c (#580): with <c>TSWAP_DIFF_LIST=1</c> the differential lists every differing run (unshrunk, each with its
    /// differing locations and the run itself) before it fails on the first, so a change to an outcome can be accounted
    /// for run by run.
    /// </summary>
    internal static bool ListEveryDifferingRun => Environment.GetEnvironmentVariable("TSWAP_DIFF_LIST") == "1";

    private void FrozenAgainstToday(IEnumerable<GenRun> corpus, string which)
    {
        var watch = Stopwatch.StartNew();
        var differing = 0;
        Action<GenRun, List<string>>? each = ListEveryDifferingRun
            ? (run, located) =>
            {
                differing++;
                output.WriteLine($"=== differing run {differing}: {run.Label} (seed {run.Seed})");
                foreach (var line in located)
                    output.WriteLine("  " + line);
                output.WriteLine("  --- the run ---");
                output.WriteLine(run.Describe());
            }
            : null;
        var failure = Differential.Corpus(TodayPipeline.Instance, FrozenPipeline.Instance, corpus, out var runs, each);
        output.WriteLine($"differential ({which}): {runs} runs (each scanned twice, --json on every {Differential.JsonEvery}th) in {watch.Elapsed.TotalSeconds:F1} s");
        if (each is not null)
            output.WriteLine($"differential ({which}): {differing} differing runs");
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
    /// Brief B6c (#580): handed a callback, the differential goes on past the first differing run and hands it every
    /// differing run, in corpus order with its differing locations; the failure report is the first one's, as without.
    /// </summary>
    [Fact]
    public void WithACallback_EveryDifferingRunIsListed_AndTheReportIsTheFirstsAsWithout()
    {
        var corpus = Corpus().Take(300).ToList();
        var without = Differential.Corpus(TodayPipeline.Instance, PlantedPipeline.CellFlip, corpus, out _);
        var listed = new List<(GenRun Run, List<string> Located)>();
        var with = Differential.Corpus(TodayPipeline.Instance, PlantedPipeline.CellFlip, corpus, out var runs, (r, l) => listed.Add((r, l)));
        Assert.Equal(corpus.Count, runs);
        Assert.True(listed.Count >= 2, $"{listed.Count} differing runs in the first {corpus.Count}");
        Assert.Equal(without, with);
        Assert.Contains($"(seed {listed[0].Run.Seed})", with!, StringComparison.Ordinal);
        Assert.Equal(listed.Select(x => x.Run.Seed).ToList(),
            corpus.Where(r => listed.Any(x => ReferenceEquals(x.Run, r))).Select(r => r.Seed).ToList());
        Assert.All(listed, x => Assert.Contains(x.Located, l => l.StartsWith("judged ", StringComparison.Ordinal)));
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
        // The corpus's first run the plant changes, and the shrinker, are deterministic: one converted K value under no
        // exclusion, flipped to suspicious. Its item line and its judged line each get the rows line of that value.
        Assert.StartsWith("today and cell-flip differ on systematic secret/empty/Plain (seed 1000000); shrunk:", failure, StringComparison.Ordinal);
        const string rows = "    today's deciding rows: cell.none.k override.keep";
        Assert.Equal(5, section.Count);
        Assert.Equal("exit: 0 | 2", section[0]);
        Assert.StartsWith("item a.yaml|d1|zqsentinel_password|#1 own: ", section[1], StringComparison.Ordinal);
        Assert.Equal(rows, section[2]);
        Assert.StartsWith("judged a.yaml|d1|zqsentinel_password|#1: ", section[3], StringComparison.Ordinal);
        Assert.Equal(rows, section[4]);
        var projections = failure[failure.IndexOf("--- today's projection ---", StringComparison.Ordinal)..];
        Assert.DoesNotContain("override.", projections, StringComparison.Ordinal);
        Assert.DoesNotContain("deciding rows", projections, StringComparison.Ordinal);
    }

    /// <summary>
    /// Brief B6b-2 (#580): on an unshrunk run where flipping every converted sentinel value makes several judged locations
    /// differ, with different deciding rows, each judged differing location has a rows line of its own right under it, and that line names the cell row
    /// that gave the location its row, one of its hits and its cell (the last decision: the final judgement's), and an
    /// override row of the table.
    /// </summary>
    [Fact]
    public void EveryJudgedDifferingLocation_HasItsOwnDecidingRowsLine()
    {
        var flipAll = new PlantedPipeline("flip-all", j => !j.Scalar.IsKey && j.Judgement.Action is ItemAction.Converted
            && Sentinel.Carries(j.Scalar.Value), all: true);
        using var ws = new HarnessWorkspace();
        foreach (var run in Corpus().Where(r => r.Convert.Kind is GenConvertKind.None))
        {
            var located = Differential.Located(TodayPipeline.Instance, flipAll, ws, run, json: false, out _);
            var judged = Enumerable.Range(0, located.Count).Where(i => located[i].StartsWith("judged ", StringComparison.Ordinal)).ToList();
            // Several locations, and not all with the same rows: a constant rows line can't pass.
            if (judged.Count < 2 || judged.Select(i => i + 1 < located.Count ? located[i + 1] : "").Distinct().Count() < 2)
                continue;
            output.WriteLine($"{run.Label} (seed {run.Seed}): {judged.Count} judged locations differ\n" + string.Join("\n", located));
            foreach (var i in judged)
            {
                Assert.True(i + 1 < located.Count && located[i + 1].StartsWith("    today's deciding rows: ", StringComparison.Ordinal),
                    $"no rows line under {located[i]}");
                var last = located[i + 1]["    today's deciding rows: ".Length..].Split("; then ")[^1].Split(' ');
                var cell = Assert.Single(DecisionTable.Cells, c => c.Id == last[0]);
                Assert.Contains(DecisionTable.Overrides, r => r.Id == last[1]);
                // The live side's judged facts: the text before " | " (the plant's side follows it).
                var live = located[i][..located[i].IndexOf(" | ", StringComparison.Ordinal)];
                var hits = System.Text.RegularExpressions.Regex.Match(live, "hits=([^=]*) row=").Groups[1].Value.Split(", ");
                Assert.Contains($" row={cell.Row} cell={cell.Cell} ", live, StringComparison.Ordinal);
                Assert.Contains(cell.Hit.ToString(), hits);
            }
            return;
        }
        Assert.Fail("no run of the corpus has two judged locations the plant changes with different rows");
    }

    private static int CountOf(string text, string part)
    {
        var n = 0;
        for (var i = text.IndexOf(part, StringComparison.Ordinal); i >= 0; i = text.IndexOf(part, i + part.Length, StringComparison.Ordinal))
            n++;
        return n;
    }
}
