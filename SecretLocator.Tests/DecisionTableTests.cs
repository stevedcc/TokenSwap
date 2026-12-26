using Xunit;
using Xunit.Abstractions;

namespace SecretLocator.Tests;

/// <summary>
/// Brief B6b-2 (#580): a value scalar's judgement as facts, a cell table and an ordered override table. The golden below
/// was written from <see cref="Detection.CellOf"/> before the cell table existed (item 2: twelve of the 36 cells never
/// decide a judgement on either default corpus, so only this catches a transcription error there).
/// </summary>
public sealed class DecisionTableTests(ITestOutputHelper output)
{
    /// <summary>The hits in <see cref="RuleHits"/>' order, one column each: every single-flag member, <c>None</c> left out.</summary>
    private static readonly RuleHits[] Columns =
    [
        RuleHits.K, RuleHits.V, RuleHits.Kubernetes, RuleHits.CapabilityUrl, RuleHits.CapabilityWord, RuleHits.Fallback,
        RuleHits.Entropy, RuleHits.F, RuleHits.Chosen,
    ];

    /// <summary>
    /// D6's 36 cells as <see cref="Detection.CellOf"/> gave them at e3e7e719, one row per <see cref="TableRow"/> and one
    /// column per <see cref="Columns"/> entry: <c>-</c> silent, <c>?</c> suspicious, <c>x</c> excluded-shape, <c>C</c> converted.
    /// Brief B6b-3 (#580), item 1 decision 4: the Chosen column is converted in every row (<see cref="Detection.Chosen"/>
    /// looks it up); three of its cells changed (they were today's wildcards, which nothing looked up).
    /// </summary>
    private static readonly (TableRow Row, string Cells)[] Golden =
    [
        //                           K V Ku CU CW Fb En F Ch
        (TableRow.ValueExclusion,    "- x - C C - - x C"),
        (TableRow.OperatorExclusion, "- x x ? - - ? x C"),
        (TableRow.BuiltInExclusion,  "- x x C C ? ? x C"),
        (TableRow.None,              "C C C C C ? ? C C"),
    ];

    private static TableCell CellOfSymbol(string symbol) => symbol switch
    {
        "-" => TableCell.Silent,
        "?" => TableCell.Suspicious,
        "x" => TableCell.ExcludedShape,
        "C" => TableCell.Converted,
        _ => throw new ArgumentException("unknown cell symbol " + symbol),
    };

    /// <summary>The golden itself covers every <see cref="TableRow"/> and every single-flag <see cref="RuleHits"/> once.</summary>
    [Fact]
    public void TheGolden_CoversEveryRowAndEverySingleHit()
    {
        Assert.Equal(Enum.GetValues<TableRow>().Order(), Golden.Select(g => g.Row).Order());
        Assert.Equal(Enum.GetValues<RuleHits>().Where(h => h is not RuleHits.None), Columns);
        Assert.All(Golden, g => Assert.Equal(Columns.Length, g.Cells.Split(' ').Length));
    }

    /// <summary>Each of the 36 (row, hit) cells equals the golden.</summary>
    [Fact]
    public void CellOf_EqualsTheGolden()
    {
        var wrong = new List<string>();
        foreach (var (row, cells) in Golden)
        {
            var symbols = cells.Split(' ');
            for (var i = 0; i < Columns.Length; i++)
                if (Detection.CellOf(row, Columns[i]) is var actual && actual != CellOfSymbol(symbols[i]))
                    wrong.Add($"({row}, {Columns[i]}): {actual}, the golden says {CellOfSymbol(symbols[i])}");
        }
        output.WriteLine($"cells checked against the golden: {Golden.Length * Columns.Length}");
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    /// <summary>
    /// Outside the 36 (row, single hit) pairs (no hit, or several flags at once) <see cref="Detection.CellOf"/> is silent:
    /// the orchestrator's ruling in B6b-2's final review. Every (row, any combination of the 9 flags) input outside the 36
    /// cells is silent: 2048 inputs, 2012 outside.
    /// </summary>
    [Fact]
    public void CellOf_EveryInputOutsideThe36Cells_IsSilent()
    {
        var singles = Enum.GetValues<RuleHits>().Where(h => h is not RuleHits.None).ToHashSet();
        var inputs = 0;
        var outside = 0;
        foreach (var row in Enum.GetValues<TableRow>())
        {
            for (var n = 0; n < 1 << singles.Count; n++)
            {
                inputs++;
                var hits = (RuleHits)n;
                // RuleHits' flags are bits 0-8, so n runs over every combination of them.
                if (singles.Contains(hits))
                    continue;
                outside++;
                Assert.True(Detection.CellOf(row, hits) is TableCell.Silent, $"({row}, {hits}): {Detection.CellOf(row, hits)}");
            }
        }
        output.WriteLine($"inputs {inputs}; outside the 36 cells {outside}, every one silent");
        Assert.Equal(2048, inputs);
        Assert.Equal(2012, outside);
    }

    /// <summary>The YAML the allocation measurement judges: the probes' kinds of value, with and without hits.</summary>
    private const string Measured =
        "totp:\n  secret_size: 32\nsecret_size: 32\npassword_ttl: 30s\npassword_delay: 30s\npassword_type: none\n"
        + "db_password: none\npassword_key: false\nexisting_password_token: none\npassword_enabled: true\ntoken_key: bearer\n"
        + "configMap:\n  tokenType: 'bearer'\nreplicas: 3\nname: web\nimage: nginx:1.27\npassword: hunter2hunter2\n"
        + "api_token: ghp_" + DetectionTests.Rest36 + "\n";

    /// <summary>
    /// Final review M2: the override lookup allocates nothing (it walks an array), and the bytes one value scalar's
    /// judgement allocates are measured and printed.
    /// </summary>
    [Fact]
    public void TheOverrideLookup_AllocatesNothing_AndJudgesAllocationIsMeasured()
    {
        var combinations = Combinations().ToList();
        foreach (var (facts, run) in combinations)
            DecisionTable.Override(facts, run);
        var before = GC.GetAllocatedBytesForCurrentThread();
        foreach (var (facts, run) in combinations)
            DecisionTable.Override(facts, run);
        var lookup = GC.GetAllocatedBytesForCurrentThread() - before;
        var r = DetectionTests.ReadYaml(Measured);
        var values = r.Scalars.Where(x => !x.IsKey).ToList();
        var context = new ScalarContext(InputFormat.Yaml, false, Measured);
        long Bytes(Func<ScannedScalar, Judgement> judge)
        {
            foreach (var s in values)
                judge(s);
            var start = GC.GetAllocatedBytesForCurrentThread();
            for (var k = 0; k < 1000; k++)
                foreach (var s in values)
                    judge(s);
            return (GC.GetAllocatedBytesForCurrentThread() - start) / (1000L * values.Count);
        }
        var live = Bytes(s => Detection.Judge(s, context, DetectionRules.BuiltIn));
        output.WriteLine($"override lookup: {lookup} bytes for {combinations.Count} lookups");
        output.WriteLine($"Judge, mean bytes per value scalar over {values.Count}: {live}");
        Assert.Equal(0, lookup);
    }

    // ---------------------------------------------------------------- item 1: the probes, each decided by one named row

    /// <summary>The decision of the value scalar at <paramref name="path"/>, as <see cref="Detection.Judge"/> wraps it.</summary>
    private static ScalarDecision DecideYaml(string yaml, string path)
    {
        var r = DetectionTests.ReadYaml(yaml);
        var s = Assert.Single(r.Scalars, x => !x.IsKey && YamlScalarReaderTests.PathText(x.Path) == path);
        var context = new ScalarContext(InputFormat.Yaml, Detection.SecretDocuments(r).Contains(s.Document), yaml);
        var decision = Detection.Decide(s, context, DetectionRules.BuiltIn);
        Assert.Equal(Detection.Judge(s, context, DetectionRules.BuiltIn), decision.Judgement);
        return decision;
    }

    private static string Shape(Judgement j) =>
        $"{j.Action} hits={j.Hits} row={j.Row} cell={j.Cell} silencer={j.Silencer ?? "-"} stored={j.StoredOutcome?.Action.ToString() ?? "-"}";

    /// <summary>
    /// The B6b review's probes (GLM, 2026-12-18) and the brief's other named cases keep today's judgement, and each is
    /// decided by the override row the brief's precedence gives it.
    /// </summary>
    [Theory]
    [InlineData("totp:\n  secret_size: 32\n", "totp.secret_size", "override.silence.count", "None hits=None row=None cell=Silent silencer=count stored=-")]
    [InlineData("secret_size: 32\n", "secret_size", "override.setting", "Setting hits=None row=None cell=Silent silencer=- stored=Converted")]
    [InlineData("password_ttl: 30s\n", "password_ttl", "override.setting", "Setting hits=None row=None cell=Silent silencer=- stored=Converted")]
    [InlineData("password_delay: 30s\n", "password_delay", "override.silence.duration", "None hits=None row=None cell=Silent silencer=duration stored=-")]
    [InlineData("password_type: none\n", "password_type", "override.setting", "Setting hits=None row=None cell=Silent silencer=- stored=Converted")]
    [InlineData("db_password: none\n", "db_password", "override.silence.configuration-word", "None hits=None row=None cell=Silent silencer=configuration-word stored=-")]
    [InlineData("password_key: false\n", "password_key", "override.reference", "None hits=None row=None cell=Silent silencer=reference stored=-")]
    [InlineData("existing_password_token: none\n", "existing_password_token", "override.silence.configuration-word", "None hits=None row=None cell=Silent silencer=configuration-word stored=-")]
    [InlineData("password_enabled: true\n", "password_enabled", "override.keep", "None hits=K row=ValueExclusion cell=Silent silencer=- stored=-")]
    [InlineData("token_key: bearer\n", "token_key", "override.reference", "None hits=None row=None cell=Silent silencer=reference stored=-")]
    [InlineData("configMap:\n  tokenType: 'bearer'\n", "configMap.tokenType", "override.setting", "Setting hits=None row=None cell=Silent silencer=- stored=Converted")]
    [InlineData("replicas: 3\n", "replicas", "override.nothing", "None hits=None row=None cell=Silent silencer=- stored=-")]
    public void TheProbes_KeepTodaysJudgement_DecidedByOneNamedRow(string yaml, string path, string row, string judgement)
    {
        var d = DecideYaml(yaml, path);
        Assert.Equal(row, d.Override.Id);
        Assert.Equal(judgement, Shape(d.Judgement));
    }

    /// <summary>
    /// The setting row's stored outcome is the cell's judgement before any silencer (decision 5): <c>password_ttl: 30s</c>
    /// holds the duration fact too, and its stored outcome is the converted K judgement.
    /// </summary>
    [Fact]
    public void TheSettingRowsStoredOutcome_IsTheCellsJudgement_BeforeAnySilencer()
    {
        var d = DecideYaml("password_ttl: 30s\n", "password_ttl");
        Assert.True(d.Facts.HasFlag(ScalarFacts.Duration) && d.Facts.HasFlag(ScalarFacts.IsSetting), d.Facts.ToString());
        Assert.Same(d.Step4, d.Judgement.StoredOutcome);
        Assert.Equal("Converted hits=K row=None cell=Converted silencer=- stored=-", Shape(d.Step4!));
        Assert.Equal("cell.none.k", d.Cell!.Id);
    }

    /// <summary>
    /// No hit: the nothing row decides, with no exclusion row, cell row or cell judgement computed (today's early return,
    /// now a row); a value with hits gets its winning cell row, the first in hit order to reach the maximum.
    /// </summary>
    [Fact]
    public void TheNothingRow_ComputesNoRow_AndTheCellRowIsTheFirstToReachTheMaximum()
    {
        var none = DecideYaml("replicas: 3\n", "replicas");
        Assert.Equal(ScalarFacts.HitsNone, none.Facts);
        Assert.Null(none.Cell);
        Assert.Null(none.Step4);
        Assert.Same(Judgement.Nothing, none.Judgement);
        // K and V both reach converted under no exclusion: K comes first in hit order.
        var both = DecideYaml("password: ghp_" + DetectionTests.Rest36 + "\n", "password");
        Assert.True(both.Step4!.Hits.HasFlag(RuleHits.K) && both.Step4.Hits.HasFlag(RuleHits.V), both.Step4.ToString());
        Assert.Equal("cell.none.k", both.Cell!.Id);
        Assert.Equal("override.keep", both.Override.Id);
    }

    // ---------------------------------------------------------------- item 2: exhaustiveness

    /// <summary>Every scalar fact the override table reads: every member of <see cref="ScalarFacts"/> but the empty set.</summary>
    private static readonly ScalarFacts[] Facts = [.. Enum.GetValues<ScalarFacts>().Where(f => f is not ScalarFacts.None)];

    /// <summary>Brief B6b-3 (#580): every run fact: every member of <see cref="RunFacts"/> but the empty set.</summary>
    private static readonly RunFacts[] RunFactsAll = [.. Enum.GetValues<RunFacts>().Where(f => f is not RunFacts.None)];

    /// <summary>The number of facts a combination is made of: the scalar facts, then the run facts.</summary>
    private static int FactCount => Facts.Length + RunFactsAll.Length;

    /// <summary>Combination <paramref name="n"/>: bit k (k below the scalar facts' count) is scalar fact k, the rest the run facts.</summary>
    private static (ScalarFacts Facts, RunFacts Run) Combination(int n) =>
        (Facts.Where((_, k) => (n & (1 << k)) != 0).Aggregate(ScalarFacts.None, (a, f) => a | f),
            RunFactsAll.Where((_, k) => (n & (1 << (Facts.Length + k))) != 0).Aggregate(RunFacts.None, (a, f) => a | f));

    private static readonly Lazy<(ScalarFacts Facts, RunFacts Run)[]> AllCombinations =
        new(() => [.. Enumerable.Range(0, 1 << FactCount).Select(Combination)]);

    /// <summary>
    /// Every combination of every scalar fact and every run fact (over-approximate: no filtering by what the classifiers
    /// and the passes can establish together).
    /// </summary>
    private static IEnumerable<(ScalarFacts Facts, RunFacts Run)> Combinations() => AllCombinations.Value;

    /// <summary>A source that names a brief (T72b, B5b, B3a, ...).</summary>
    private static bool NamesABrief(string source) => System.Text.RegularExpressions.Regex.IsMatch(source, @"\b[TB][0-9]+[a-z]?\b");

    /// <summary>
    /// Every combination of every fact is decided by a row whose source names a brief, never by the fall-through; the
    /// combinations each row decides are counted. Brief B6c (#580), item 5: no source holds a quirk any more.
    /// </summary>
    [Fact]
    public void EveryCombinationOfFacts_IsDecidedByABriefsRow_NeverTheFallThrough()
    {
        var byRow = new Dictionary<string, int>(StringComparer.Ordinal);
        var wrong = new List<string>();
        var count = 0;
        foreach (var (facts, run) in Combinations())
        {
            count++;
            var row = DecisionTable.Override(facts, run);
            byRow[row.Id] = byRow.GetValueOrDefault(row.Id) + 1;
            if (row.Id == "override.fall-through")
                wrong.Add($"{facts}; {run}: the fall-through");
            else if (!NamesABrief(row.Source))
                wrong.Add($"{facts}; {run}: {row.Id}, whose source names no brief");
        }
        output.WriteLine($"fact combinations: {count} (2^{FactCount}: {Facts.Length} scalar facts, {RunFactsAll.Length} run facts)");
        foreach (var row in DecisionTable.Overrides)
            output.WriteLine($"  {byRow.GetValueOrDefault(row.Id)} x {row.Id}");
        Assert.Equal(1 << FactCount, count);
        Assert.Equal(131_072, count);
        Assert.True(wrong.Count == 0, $"{wrong.Count} combinations:\n" + string.Join("\n", wrong.Take(50)));
        Assert.Equal(DecisionTable.Overrides.Count, DecisionTable.Overrides.Select(r => r.Id).Distinct().Count());
        Assert.Equal("override.fall-through", DecisionTable.Overrides[^1].Id);
        Assert.DoesNotContain(DecisionTable.Overrides, r => r.Source.Contains("quirk", StringComparison.Ordinal));
    }

    /// <summary>Every fact is read by at least one row's condition (a new fact with no row fails).</summary>
    [Fact]
    public void EveryFact_IsReadBySomeRow()
    {
        var unread = Facts.Where(f => !DecisionTable.Overrides.Any(r => r.Reads.Contains(f))).ToList();
        Assert.True(unread.Count == 0, "facts no row reads: " + string.Join(", ", unread));
    }

    /// <summary>Brief B6b-3 (#580): every run fact is read by at least one row's condition (a new run fact with no row fails).</summary>
    [Fact]
    public void EveryRunFact_IsReadBySomeRow()
    {
        var unread = RunFactsAll.Where(f => !DecisionTable.Overrides.Any(r => r.RunReads.Contains(f))).ToList();
        Assert.True(unread.Count == 0, "run facts no row reads: " + string.Join(", ", unread));
    }

    /// <summary>
    /// Each row's declared facts are exactly the facts its condition reads: over every combination, flipping a declared fact
    /// changes the condition somewhere, and flipping any other fact never does.
    /// </summary>
    [Fact]
    public void EachRowsDeclaredFacts_AreExactlyTheFactsItsConditionReads()
    {
        var wrong = new List<string>();
        foreach (var row in DecisionTable.Overrides)
        {
            Assert.Equal(row.Reads.Count, row.Reads.Distinct().Count());
            Assert.Equal(row.RunReads.Count, row.RunReads.Distinct().Count());
            foreach (var fact in Facts)
            {
                var read = Combinations().Any(c => row.Condition(c.Facts, c.Run) != row.Condition(c.Facts ^ fact, c.Run));
                if (read != row.Reads.Contains(fact))
                    wrong.Add($"{row.Id}: {fact} is {(read ? "read but not declared" : "declared but not read")}");
            }
            foreach (var fact in RunFactsAll)
            {
                var read = Combinations().Any(c => row.Condition(c.Facts, c.Run) != row.Condition(c.Facts, c.Run ^ fact));
                if (read != row.RunReads.Contains(fact))
                    wrong.Add($"{row.Id}: run fact {fact} is {(read ? "read but not declared" : "declared but not read")}");
            }
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    /// <summary>
    /// The cell table holds exactly one entry for every (<see cref="TableRow"/>, single <see cref="RuleHits"/>) pair (a new
    /// hit or row with no entry fails), each with a unique id and a source naming a brief. Brief B6b-3 (#580), item 1
    /// decision 4: the Chosen column is looked up (<see cref="Detection.Chosen"/>); brief B6c (#580), item 5: no source holds a quirk.
    /// </summary>
    [Fact]
    public void TheCellTable_HasExactlyOneEntryPerRowAndSingleHit()
    {
        var pairs = Enum.GetValues<TableRow>().SelectMany(r => Enum.GetValues<RuleHits>().Where(h => h is not RuleHits.None).Select(h => (r, h))).ToList();
        var wrong = new List<string>();
        foreach (var (row, hit) in pairs)
            if (DecisionTable.Cells.Count(c => c.Row == row && c.Hit == hit) is var n && n != 1)
                wrong.Add($"({row}, {hit}): {n} entries");
        foreach (var c in DecisionTable.Cells.Where(c => !pairs.Contains((c.Row, c.Hit))))
            wrong.Add($"{c.Id}: ({c.Row}, {c.Hit}) is no (row, single hit) pair");
        foreach (var c in DecisionTable.Cells.Where(c => !NamesABrief(c.Source)))
            wrong.Add($"{c.Id}: its source names no brief");
        foreach (var c in DecisionTable.Cells.Where(c => c.Source.Contains("quirk", StringComparison.Ordinal)))
            wrong.Add($"{c.Id}: its source holds a quirk");
        foreach (var c in DecisionTable.Cells.Where(c => c.Hit is RuleHits.Chosen && (c.Source != "B5d decision 4" || c.Cell is not TableCell.Converted)))
            wrong.Add($"{c.Id}: {c.Cell}, source {c.Source}");
        output.WriteLine($"cell table: {DecisionTable.Cells.Count} entries for {pairs.Count} pairs");
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
        Assert.Equal(pairs.Count, DecisionTable.Cells.Count);
        Assert.Equal(DecisionTable.Cells.Count, DecisionTable.Cells.Select(c => c.Id).Distinct().Count());
    }

    /// <summary>What a row's output is, in its <see cref="DecisionTable.OverrideRow.Output"/> words, from what it returns.</summary>
    private static string OutputShape(DecisionTable.OverrideRow row, Judgement step4)
    {
        Judgement j;
        try
        {
            j = row.Decide(step4);
        }
        catch (InvalidOperationException)
        {
            return "none: throws";
        }
        if (ReferenceEquals(j, step4))
            return "the cell's judgement";
        if (ReferenceEquals(j, Judgement.Nothing))
            return "Judgement.Nothing";
        if (j.Silencer is { } silencer && j == (Judgement.Nothing with { Silencer = silencer }))
            return $"Judgement.Nothing with {{ Silencer = {silencer} }}";
        if (ReferenceEquals(j.StoredOutcome, step4) && j == new Judgement(RuleHits.None, TableRow.None, TableCell.Silent, ItemAction.Setting, null, false) { StoredOutcome = step4 })
            return "Judgement(None, None, Silent, Setting) { StoredOutcome = the cell's judgement }";
        // Brief B6b-3 (#580): the chosen row and the env-name row (a copy of the cell's judgement, so not the same reference).
        if (j == (step4 with { CapabilityUrlCause = false }))
            return "the cell's judgement with { CapabilityUrlCause = false }";
        if (j == (step4 with { Action = ItemAction.LeftInPlace, Reason = ItemReasons.Position, CapabilityUrlCause = false }))
            return "the cell's judgement with { Action = LeftInPlace, Reason = position, CapabilityUrlCause = false }";
        return "unrecognised: " + j;
    }

    /// <summary>
    /// Final review M4: each override row's <see cref="DecisionTable.OverrideRow.Output"/> (the output shape the brief has
    /// rows carry) says what its output function returns, for a cell judgement of K converted.
    /// </summary>
    [Fact]
    public void EachOverrideRowsOutput_SaysWhatItReturns()
    {
        var step4 = new Judgement(RuleHits.K, TableRow.None, TableCell.Converted, ItemAction.Converted, null, false);
        var wrong = DecisionTable.Overrides.Where(r => r.Output != OutputShape(r, step4))
            .Select(r => $"{r.Id}: says \"{r.Output}\", returns \"{OutputShape(r, step4)}\"").ToList();
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }
    // ---------------------------------------------------------------- brief B6b-3, item 1: the passes' re-lookups

    /// <summary>The value scalar at <paramref name="path"/> and its context.</summary>
    private static (ScannedScalar Scalar, ScalarContext Context) ScalarOf(string yaml, string path)
    {
        var r = DetectionTests.ReadYaml(yaml);
        var s = Assert.Single(r.Scalars, x => !x.IsKey && YamlScalarReaderTests.PathText(x.Path) == path);
        return (s, new ScalarContext(InputFormat.Yaml, Detection.SecretDocuments(r).Contains(s.Document), yaml));
    }

    /// <summary>
    /// A setting revived by the demotion, or chosen with <c>--convert</c> as a suggestion, is looked up again with its run
    /// fact and gets the cell's judgement before any silencer, as its first judgement's <c>StoredOutcome</c> is
    /// (<c>password_ttl: 30s</c> holds the duration fact too and is converted, not duration-silenced).
    /// </summary>
    [Theory]
    [InlineData("password_ttl: 30s\n", "password_ttl", (int)RunFacts.Revived, "override.revived")]
    [InlineData("password_ttl: 30s\n", "password_ttl", (int)RunFacts.ChosenSuggestion, "override.chosen-suggestion")]
    [InlineData("secret_size: 32\n", "secret_size", (int)RunFacts.Revived, "override.revived")]
    [InlineData("password_type: none\n", "password_type", (int)RunFacts.ChosenSuggestion, "override.chosen-suggestion")]
    public void ARevivedOrChosenSetting_GetsTheCellsJudgement(string yaml, string path, int runFact, string row)
    {
        var run = (RunFacts)runFact;
        var (s, context) = ScalarOf(yaml, path);
        var first = Detection.Judge(s, context, DetectionRules.BuiltIn);
        Assert.Equal(ItemAction.Setting, first.Action);
        var d = Detection.Decide(s, context, DetectionRules.BuiltIn, run: run);
        Assert.Equal(row, d.Override.Id);
        Assert.Equal(run, d.Run);
        Assert.Equal(first.StoredOutcome, d.Judgement);
        Assert.Equal("Converted hits=K row=None cell=Converted silencer=- stored=-", Shape(d.Judgement));
    }

    /// <summary>
    /// A value chosen with <c>--convert</c> is looked up with the chosen run fact: the chosen cell of its row decides (the
    /// cell row recorded is the chosen one), and the chosen row clears the cause; <see cref="Detection.Chosen"/>
    /// over its first judgement, F included, gives the same.
    /// </summary>
    [Theory]
    [InlineData("password_enabled: true\n", "password_enabled", false, "cell.value-exclusion.chosen",
        "hits=K, Chosen row=ValueExclusion cell=Converted action=Converted reason=- cause=False silencer=- setting=False stored-outcome=-")]
    [InlineData("password_name: Zq9chosenvalue\n", "password_name", false, "cell.built-in-exclusion.chosen",
        "hits=K, Chosen row=BuiltInExclusion cell=Converted action=Converted reason=- cause=False silencer=- setting=False stored-outcome=-")]
    [InlineData("password_name: Zq9chosenvalue\n", "password_name", true, "cell.built-in-exclusion.chosen",
        "hits=K, F, Chosen row=BuiltInExclusion cell=Converted action=Converted reason=- cause=False silencer=- setting=False stored-outcome=-")]
    [InlineData("webhook_name: https://hooks.slack.com/services/T0000/B0000/Zq9aaaaaaaaaaaa\n", "webhook_name", false, "cell.built-in-exclusion.chosen",
        "hits=CapabilityUrl, Chosen row=BuiltInExclusion cell=Converted action=Converted reason=- cause=False silencer=- setting=False stored-outcome=-")]
    [InlineData("hook: https://hooks.slack.com/services/T0000/B0000/Zq9aaaaaaaaaaaa\n", "hook", false, "cell.none.chosen",
        "hits=CapabilityUrl, Chosen row=None cell=Converted action=Converted reason=- cause=False silencer=- setting=False stored-outcome=-")]
    [InlineData("replicas: 3\n", "replicas", false, "cell.none.chosen",
        "hits=Chosen row=None cell=Converted action=Converted reason=- cause=False silencer=- setting=False stored-outcome=-")]
    [InlineData("items:\n  - Zq9chosenvalue\n", "items[0]", true, "cell.none.chosen",
        "hits=F, Chosen row=None cell=Converted action=LeftInPlace reason=position cause=False silencer=- setting=False stored-outcome=-")]
    public void AChosenValue_IsTheChosenCell(string yaml, string path, bool f, string cellRow, string judgement)
    {
        var (s, context) = ScalarOf(yaml, path);
        var d = Detection.Decide(s, context, DetectionRules.BuiltIn, f, RunFacts.Chosen);
        Assert.Equal("override.chosen", d.Override.Id);
        Assert.Equal(cellRow, d.Cell!.Id);
        Assert.Equal(judgement, Judged(d.Judgement));
        Assert.Equal(d.Judgement, Detection.Chosen(s, context, DetectionRules.BuiltIn, Detection.Judge(s, context, DetectionRules.BuiltIn, f)));
    }

    /// <summary>
    /// The env-name check's run fact: a converted split value is left in place (<c>position</c>), its hits, row and cell
    /// kept and its cause cleared, also over a chosen value.
    /// </summary>
    [Theory]
    [InlineData("hook: https://hooks.slack.com/services/T0000/B0000/Zq9aaaaaaaaaaaa\n", "hook", (int)RunFacts.None)]
    [InlineData("password: Zq9chosenvalue\n", "password", (int)RunFacts.None)]
    [InlineData("password: Zq9chosenvalue\n", "password", (int)RunFacts.Chosen)]
    [InlineData("password_ttl: 30s\n", "password_ttl", (int)RunFacts.Revived)]
    [InlineData("password_ttl: 30s\n", "password_ttl", (int)RunFacts.ChosenSuggestion)]
    public void TheEnvNameFact_LeavesTheConvertedValueInPlace(string yaml, string path, int beforeFacts)
    {
        var before = (RunFacts)beforeFacts;
        var (s, context) = ScalarOf(yaml, path);
        var converted = Detection.Decide(s, context, DetectionRules.BuiltIn, run: before).Judgement;
        Assert.Equal(ItemAction.Converted, converted.Action);
        var d = Detection.Decide(s, context, DetectionRules.BuiltIn, run: before | RunFacts.EnvNameKnown);
        Assert.Equal("override.env-name", d.Override.Id);
        Assert.Equal(converted with { Action = ItemAction.LeftInPlace, Reason = ItemReasons.Position, CapabilityUrlCause = false }, d.Judgement);
    }

    /// <summary>
    /// The chosen row and the env-name row clear a capability-url cause the cell's judgement has (a capability URL alone,
    /// converted under no exclusion): the output shape's "CapabilityUrlCause = false" is shown, not assumed.
    /// </summary>
    [Fact]
    public void TheChosenAndEnvNameRows_ClearTheCause()
    {
        var step4 = new Judgement(RuleHits.CapabilityUrl, TableRow.None, TableCell.Converted, ItemAction.Converted, null, true);
        var chosen = Assert.Single(DecisionTable.Overrides, r => r.Id == "override.chosen").Decide(step4);
        Assert.Equal(step4 with { CapabilityUrlCause = false }, chosen);
        var env = Assert.Single(DecisionTable.Overrides, r => r.Id == "override.env-name").Decide(step4);
        Assert.Equal(step4 with { Action = ItemAction.LeftInPlace, Reason = ItemReasons.Position, CapabilityUrlCause = false }, env);
        var (s, context) = ScalarOf("hook: https://hooks.slack.com/services/T0000/B0000/Zq9aaaaaaaaaaaa\n", "hook");
        Assert.True(Detection.Judge(s, context, DetectionRules.BuiltIn).CapabilityUrlCause);
        Assert.False(Detection.Decide(s, context, DetectionRules.BuiltIn, run: RunFacts.Chosen).Judgement.CapabilityUrlCause);
    }

    /// <summary>The override table's order, as brief B6b-3 decides it.</summary>
    [Fact]
    public void TheOverrideRows_AreInTheBriefsOrder()
    {
        Assert.Equal(
        [
            "override.nothing", "override.env-name", "override.chosen", "override.chosen-suggestion", "override.revived",
            "override.setting", "override.reference", "override.silence.placeholder", "override.silence.configuration-word",
            "override.silence.count", "override.silence.template", "override.silence.duration", "override.silence.quoted-boolean",
            "override.keep", "override.fall-through",
        ], DecisionTable.Overrides.Select(r => r.Id));
    }

    /// <summary>The names a host prints: the scalar's facts in the enum's order, then the run's.</summary>
    [Theory]
    [InlineData("password_ttl: 30s\n", "password_ttl", (int)RunFacts.None, "hits-exactly-k, row-is-none, setting-outcome, is-setting, duration")]
    [InlineData("password_ttl: 30s\n", "password_ttl", (int)RunFacts.Revived, "hits-exactly-k, row-is-none, setting-outcome, is-setting, duration, revived")]
    [InlineData("replicas: 3\n", "replicas", (int)RunFacts.None, "hits-none")]
    [InlineData("password: Zq9chosenvalue\n", "password", (int)(RunFacts.Chosen | RunFacts.EnvNameKnown), "row-is-none, setting-outcome, chosen, env-name-known")]
    public void FactNames_AreTheFactsThatHeld_InOrder(string yaml, string path, int run, string names)
    {
        var (s, context) = ScalarOf(yaml, path);
        Assert.Equal(names, string.Join(", ", Detection.Decide(s, context, DetectionRules.BuiltIn, run: (RunFacts)run).FactNames()));
    }

    private static string Judged(Judgement j) =>
        $"hits={j.Hits} row={j.Row} cell={j.Cell} action={j.Action} reason={j.Reason ?? "-"} cause={j.CapabilityUrlCause} " +
        $"silencer={j.Silencer ?? "-"} setting={j.Action is ItemAction.Setting} stored-outcome=" + (j.StoredOutcome is { } so ? "(" + Judged(so) + ")" : "-");
}
