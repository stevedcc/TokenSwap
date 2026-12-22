using System.Diagnostics;
using System.Reflection;
using TswapCore.Extract;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6b-3 (#580), item 2 decision 6: on every generated run with <c>-v</c>, the row <c>-v</c> names is the row that
/// decided. For an item (or silenced value) whose decider is an override row, that row is the first whose condition holds
/// over the named facts (the test's own walk), the named facts are the scalar's, and the row's output, unwrapped as
/// <c>Explain</c> unwraps (a setting's stored outcome), is the judgement <c>-v</c> explains. For any other item the id is the
/// one this test's own table expects for that kind of item; the table is written by hand and total.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class DeciderPropertyTests(ITestOutputHelper output)
{
    /// <summary>A kind of item: each non-null field must equal the item's; the first matching row gives the expected id.</summary>
    private sealed record KindRow(ItemSource? Source, string? Reason, string? Basis, bool? Held, bool? SetAside, bool? Attached, string Expected)
    {
        public bool Matches(ExtractItem item, Explanation why) =>
            (Source is null || item.Source == Source) && (Reason is null || item.Reason == (Reason == "-" ? null : Reason))
            && (Basis is null || why.Basis == (Basis == "-" ? null : Basis)) && (Held is null || item.HeldRepeat == Held)
            && (SetAside is null || (item.SetAsideOn is not null) == SetAside) && (Attached is null || (item.Action is ItemAction.Attached) == Attached);

        public override string ToString() => $"KindRow({Source}, {Reason}, {Basis}, held {Held}, set-aside {SetAside}, attached {Attached}: {Expected})";
    }

    /// <summary>The table decides it (an override row).</summary>
    private const string Table = "table";

    /// <summary>The test's own table of item kinds, in order. Written by hand: never derived from the production function.</summary>
    private static readonly KindRow[] Kinds =
    [
        new(null, ItemReasons.Changed, null, null, null, null, "pass.changed"),
        new(null, ItemReasons.WriteFailed, null, null, null, null, "pass.write-failed"),
        new(ItemSource.Value, ItemReasons.Elsewhere, Explanation.Bases.ShortRepeat, true, null, null, "pass.held-repeat"),
        new(null, ItemReasons.Elsewhere, Explanation.Bases.Elsewhere, false, null, null, "pass.elsewhere"),
        new(ItemSource.Value, "-", Explanation.Bases.Setting, null, null, true, "pass.attached"),
        new(null, ItemReasons.StyleNotExact, null, null, false, false, "pass.style-not-exact"),
        new(null, ItemReasons.TypeConflict, null, null, false, false, "pass.type-conflict"),
        new(null, ItemReasons.NotStorable, null, null, true, false, "pass.set-aside"),
        new(null, "-", Explanation.Bases.Undecodable, null, false, false, "pass.undecodable"),
        new(ItemSource.Value, EmbeddedConfig.Reason, Explanation.Bases.EmbeddedConfig, null, false, false, "pass.embedded-config"),
        new(ItemSource.Comment, "-", Explanation.Bases.Comment, null, false, false, "judge.comment"),
        new(ItemSource.Key, ItemReasons.Key, "-", null, false, false, "judge.key"),
        new(ItemSource.Key, "-", "-", null, false, false, "judge.key"),
        new(ItemSource.Value, "-", "-", false, false, false, Table),
        new(ItemSource.Value, "-", Explanation.Bases.Setting, false, false, false, Table),
        new(ItemSource.Value, ItemReasons.NotStorable, "-", false, false, false, Table),
        new(ItemSource.Value, ItemReasons.ExcludedShape, "-", false, false, false, Table),
        new(ItemSource.Value, ItemReasons.K8sData, "-", false, false, false, Table),
        new(ItemSource.Value, ItemReasons.MarkerText, "-", false, false, false, Table),
        new(ItemSource.Value, ItemReasons.AmbiguousNumber, "-", false, false, false, Table),
        new(ItemSource.Value, ItemReasons.Flow, "-", false, false, false, Table),
        new(ItemSource.Value, ItemReasons.Position, "-", false, false, false, Table),
        new(ItemSource.Value, ItemReasons.Block, "-", false, false, false, Table),
    ];

    private static IEnumerable<string> Constants(Type type) =>
        type.GetFields(BindingFlags.Public | BindingFlags.Static).Where(f => f.IsLiteral).Select(f => (string)f.GetRawConstantValue()!);

    /// <summary>The kind table is total: a row for every <see cref="ItemReasons"/> constant, basis and item source.</summary>
    [Fact]
    public void TheKindTable_HasARowForEveryReasonBasisAndSource()
    {
        var missing = Constants(typeof(ItemReasons)).Where(r => !Kinds.Any(k => k.Reason == r)).Select(r => "reason " + r)
            .Concat(Constants(typeof(Explanation.Bases)).Where(b => !Kinds.Any(k => k.Basis == b)).Select(b => "basis " + b))
            .Concat(Enum.GetValues<ItemSource>().Where(s => !Kinds.Any(k => k.Source == s)).Select(s => "source " + s)).ToList();
        Assert.True(missing.Count == 0, "the kind table has no row for: " + string.Join(", ", missing));
    }

    /// <summary>Facts by name back to the enums (the names are fixed: the enum members', hyphenated).</summary>
    private static (ScalarFacts Facts, RunFacts Run) Parse(IReadOnlyList<string> names)
    {
        static string Name(string member) => string.Concat(member.Select((c, i) => char.IsUpper(c) && i > 0 ? "-" + char.ToLowerInvariant(c) : char.ToLowerInvariant(c).ToString()));
        var facts = ScalarFacts.None;
        var run = RunFacts.None;
        foreach (var name in names)
        {
            if (Enum.GetValues<ScalarFacts>().FirstOrDefault(f => f is not ScalarFacts.None && Name(f.ToString()) == name) is var sf and not ScalarFacts.None)
                facts |= sf;
            else if (Enum.GetValues<RunFacts>().FirstOrDefault(f => f is not RunFacts.None && Name(f.ToString()) == name) is var rf and not RunFacts.None)
                run |= rf;
            else
                throw new InvalidOperationException("an unknown fact name " + name);
        }
        return (facts, run);
    }

    /// <summary>Why an override row's naming is wrong, or null: the walk, the facts, the output against the explained judgement.</summary>
    private static string? RowDisagreement(Explanation why, ExtractScan.ScalarJudgement j, Judgement explained)
    {
        if (why.Facts is not { } names)
            return $"{why.DecidedBy}: no facts named";
        var (facts, run) = Parse(names);
        var first = DecisionTable.Overrides.FirstOrDefault(r => r.Condition(facts, run));
        if (first?.Id != why.DecidedBy)
            return $"named {why.DecidedBy}, the first row matching the named facts ({string.Join(",", names)}) is {first?.Id}";
        var d = Detection.Decide(j.Scalar, j.Context!, j.Rules, j.Judgement.Hits.HasFlag(RuleHits.F), run);
        if (d.Facts != facts)
            return $"named facts {facts}, the scalar's are {d.Facts}";
        if (why.CellRow != d.Cell?.Id)
            return $"named cell row {why.CellRow}, the decision's is {d.Cell?.Id}";
        var output = first.Decide(d.Step4);
        var unwrapped = output.Action is ItemAction.Setting && output.StoredOutcome is { } stored ? stored : output;
        return Equals(unwrapped, explained) ? null : $"{first.Id}'s output {unwrapped}, the explained judgement {explained}";
    }

    [Fact]
    public void TheNamedRow_IsTheRowThatDecided_OnEveryGeneratedRun()
    {
        var watch = Stopwatch.StartNew();
        var runs = 0;
        var byDecider = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var failures = new List<string>();
        using var ws = new HarnessWorkspace();
        foreach (var run in DifferentialTests.Corpus())
        {
            runs++;
            var m = ws.Write(run);
            using var vault = new SimVault(run.Vault);
            var outcome = HarnessRunner.Scan(TodayPipeline.Instance, ws, m, vault, new HarnessRunner.ScanOptions(Real: false, Explain: true));
            if (outcome.Result is not { } result)
                continue;
            var judged = outcome.Judged.SelectMany(f => f.Scalars).Where(j => !j.MemberOnly)
                .GroupBy(j => (object)j.Scalar, ReferenceEqualityComparer.Instance).ToDictionary(g => g.Key, g => g.First(), ReferenceEqualityComparer.Instance);
            void Fail(string what) => failures.Add($"{run.Label} (seed {run.Seed}): {what}");
            foreach (var item in result.Items)
            {
                var why = item.Why ?? throw new InvalidOperationException("an item without its explanation under -v");
                byDecider[why.DecidedBy] = byDecider.GetValueOrDefault(why.DecidedBy) + 1;
                var kind = Kinds.FirstOrDefault(k => k.Matches(item, why));
                var where = $"{item.Source} {item.Action} {item.Reason ?? "-"} basis {why.Basis ?? "-"} at {item.Line}:{item.Column}";
                if (kind is null)
                {
                    Fail($"no kind row for {where}");
                    continue;
                }
                if (kind.Expected != Table)
                {
                    if (why.DecidedBy != kind.Expected)
                        Fail($"{where}: named {why.DecidedBy}, the kind table expects {kind.Expected}");
                    continue;
                }
                if (!why.DecidedBy.StartsWith("override.", StringComparison.Ordinal) || item.Scalar is not { } scalar || !judged.TryGetValue(scalar, out var j))
                {
                    Fail($"{where}: named {why.DecidedBy}, the kind table expects an override row");
                    continue;
                }
                var explained = item.Judgement.Action is ItemAction.Setting && item.Judgement.StoredOutcome is { } so ? so : item.Judgement;
                if (RowDisagreement(why, j, explained) is { } problem)
                    Fail($"{where}: {problem}");
            }
            foreach (var x in result.Silenced)
            {
                byDecider["silenced " + x.Why.DecidedBy] = byDecider.GetValueOrDefault("silenced " + x.Why.DecidedBy) + 1;
                var j = outcome.Judged.Single(f => f.Entry == x.File.Entry).Scalars.Single(j => !j.MemberOnly && !j.Scalar.IsKey
                    && j.Scalar.Line == x.Line && j.Scalar.Column == x.Column && j.Scalar.Document == x.Document && j.Duplicate == x.Duplicate);
                if (RowDisagreement(x.Why, j, j.Judgement) is { } problem)
                    Fail($"silenced at {x.Line}:{x.Column}: {problem}");
            }
        }
        output.WriteLine($"deciders: {runs} runs in {watch.Elapsed.TotalSeconds:F1} s");
        foreach (var (decider, n) in byDecider)
            output.WriteLine($"  {n} x {decider}");
        Assert.True(byDecider.Count > 0, "no item was explained");
        Assert.True(failures.Count == 0, $"{failures.Count} namings are wrong:\n" + string.Join("\n", failures.Take(100)));
    }
}
