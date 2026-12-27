namespace TswapCore.Extract;

/// <summary>
/// Brief B6b-2 (#580): the facts the override table reads about one value scalar, computed once per scalar before the
/// override lookup. A scalar may hold several at once. A fact about the value is false when the value is null.
/// </summary>
[Flags]
internal enum ScalarFacts
{
    /// <summary>The empty set (not a fact).</summary>
    None = 0,
    /// <summary>The scalar has no hit (no exclusion row is computed then, and no other fact).</summary>
    HitsNone = 1 << 0,
    /// <summary>The hits are exactly K (the K-only condition every override shares).</summary>
    HitsExactlyK = 1 << 1,
    /// <summary>The exclusion row is <see cref="TableRow.None"/>.</summary>
    RowIsNone = 1 << 2,
    /// <summary>The cell's outcome is one a setting replaces (converted, or left in place for flow, position, block or ambiguous-number).</summary>
    SettingOutcome = 1 << 3,
    /// <summary><see cref="SettingValues.IsSetting"/> on the value, its path and its last key's words.</summary>
    IsSetting = 1 << 4,
    /// <summary><see cref="Exclusions.IsSecretReference"/>.</summary>
    SecretReference = 1 << 5,
    /// <summary><see cref="Exclusions.IsKeyInASecretName"/>.</summary>
    KeyInASecretName = 1 << 6,
    /// <summary><see cref="Exclusions.IsPlaceholder"/>.</summary>
    Placeholder = 1 << 7,
    /// <summary><see cref="Exclusions.IsConfigurationWord"/>.</summary>
    ConfigurationWord = 1 << 8,
    /// <summary><see cref="Exclusions.IsCount"/>.</summary>
    Count = 1 << 9,
    /// <summary><see cref="Exclusions.IsWholeAction"/>.</summary>
    WholeTemplateAction = 1 << 10,
    /// <summary><see cref="Exclusions.IsDuration"/>.</summary>
    Duration = 1 << 11,
    /// <summary><see cref="Exclusions.IsQuotedBoolean"/>.</summary>
    QuotedBoolean = 1 << 12,
}

/// <summary>
/// Brief B6b-3 (#580): the facts the run's passes establish about one value scalar, after its first judgement; the override
/// table reads them beside the scalar's own facts (<see cref="ScalarFacts"/>). What makes each true stays in its pass (it reads the run and the
/// vault); the judgement that follows is the table's.
/// </summary>
[Flags]
public enum RunFacts
{
    /// <summary>The empty set (not a fact).</summary>
    None = 0,
    /// <summary><c>--convert</c> chose the value (brief B5d, decision 4; <c>ExtractConversion.Resolve</c>): a <see cref="RuleHits.Chosen"/> hit.</summary>
    Chosen = 1 << 0,
    /// <summary><c>--convert</c> chose a suggestion (a setting): its hits stay exactly K, with no <see cref="RuleHits.Chosen"/> hit.</summary>
    ChosenSuggestion = 1 << 1,
    /// <summary>The demotion found a known value in the setting (the host's <c>SettingShapes.RevivingValue</c>, brief B5b item 1).</summary>
    Revived = 1 << 2,
    /// <summary>The env-name check's condition (the host's <c>ExtractScan.CheckEnvNames</c>, brief B5c D3): a converted split env value whose name holds a known value.</summary>
    EnvNameKnown = 1 << 3,
}

/// <summary>
/// Brief B6b-2 (#580): one value scalar's decision, as <see cref="Detection.Decide"/> returns it and
/// <see cref="Detection.Judge"/> wraps it: its facts, the run facts it was looked up with (brief B6b-3), the cell row that
/// gave the winning cell (null with no hit), the override row that decided, the cell's judgement before any override (null
/// with no hit) and the final judgement. A value type: building it allocates nothing beyond today's judgements. A host sees
/// the judgement and the names of what decided it; the rows themselves are the library's.
/// </summary>
public readonly record struct ScalarDecision
{
    internal ScalarDecision(ScannedScalar scalar, ScalarFacts facts, RunFacts run, DecisionTable.CellRow? cell,
        DecisionTable.OverrideRow @override, Judgement? step4, Judgement judgement) =>
        (Scalar, Facts, Run, Cell, Override, Step4, Judgement) = (scalar, facts, run, cell, @override, step4, judgement);

    public ScannedScalar Scalar { get; }
    internal ScalarFacts Facts { get; }

    /// <summary>The run facts it was looked up with.</summary>
    public RunFacts Run { get; }

    internal DecisionTable.CellRow? Cell { get; }
    internal DecisionTable.OverrideRow Override { get; }
    internal Judgement? Step4 { get; }
    public Judgement Judgement { get; }

    /// <summary>The stable id of the override row that decided (<c>override.*</c>).</summary>
    public string OverrideId => Override.Id;

    /// <summary>The stable id of the cell row that gave the winning cell (<c>cell.*</c>); null with no hit.</summary>
    public string? CellId => Cell?.Id;

    /// <summary>
    /// The facts that held, by name (an enum member's name in lower case with hyphens between words), in the enums' order,
    /// the scalar's own first.
    /// </summary>
    public IReadOnlyList<string> FactNames()
    {
        var (facts, run) = (Facts, Run);
        return [.. Enum.GetValues<ScalarFacts>().Where(f => f is not ScalarFacts.None && facts.HasFlag(f)).Select(f => DecisionTable.FactName(f.ToString())),
            .. Enum.GetValues<RunFacts>().Where(f => f is not RunFacts.None && run.HasFlag(f)).Select(f => DecisionTable.FactName(f.ToString()))];
    }

    public override string ToString() => $"ScalarDecision({Facts}, {Run}, {Cell?.Id ?? "no cell"}, {Override.Id}, {Judgement})";
}

/// <summary>
/// Brief B6b-2 (#580): a value scalar's judgement as data. Two lookups: the cell table (D6's table, one row per exclusion
/// row and single hit) gives the cell, which <c>Detection.Outcome</c> turns into the cell's judgement; the override table
/// decides the final judgement from the scalar's facts and that judgement, first matching row in order. Each row has a
/// stable id, its source (the brief and decision that made it, the owner's of brief B6c included) and its output.
/// </summary>
internal static class DecisionTable
{
    /// <summary>A member name in lower case with hyphens between words (<c>HitsExactlyK</c>: <c>hits-exactly-k</c>).</summary>
    internal static string FactName(string member) =>
        string.Concat(member.Select((c, i) => char.IsUpper(c) && i > 0 ? "-" + char.ToLowerInvariant(c) : char.ToLowerInvariant(c).ToString()));

    /// <summary>One cell of D6's table.</summary>
    internal sealed record CellRow(string Id, TableRow Row, RuleHits Hit, TableCell Cell, string Source);

    /// <summary>
    /// One override row: its condition over the scalar facts and the run facts, the facts that condition reads (declared,
    /// never derived: <see cref="Reads"/> the scalar facts, <see cref="RunReads"/> the run facts), and its output from the
    /// cell's judgement (null with no hit). <see cref="Output"/> is the output's shape, for the reader.
    /// </summary>
    internal sealed record OverrideRow(string Id, string Source, string Output, IReadOnlyList<ScalarFacts> Reads,
        IReadOnlyList<RunFacts> RunReads, Func<ScalarFacts, RunFacts, bool> Condition, Func<Judgement?, Judgement> Decide)
    {
        public override string ToString() => $"OverrideRow({Id})";
    }

    /// <summary>
    /// Brief B6b-2 (#580): when set, <see cref="Detection.Judge"/> hands it every value scalar's decision, and
    /// the host's passes every re-lookup (brief B6b-3) (the harness's property). Null in production: nothing is recorded.
    /// </summary>
    internal static Action<ScalarDecision>? DecidedForTests;

    private const string D6 = "T72b D6";
    private const string F = "B3a D4 (F takes V's column)";
    /// <summary>Brief B6b-3 (#580), item 1 decision 4: a chosen value is converted whatever its row (B5d decision 4).</summary>
    private const string Chosen = "B5d decision 4";

    /// <summary>
    /// D6's table as data: 4 rows × 9 hits, no wildcard. Any other (row, hits) input (no hit, or several flags at once) is
    /// silent (<see cref="Detection.CellOf"/>, the orchestrator's ruling in B6b-2's final review; DecisionTableTests pins
    /// it). Brief B6b-3 (#580), item 1 decision 4: the Chosen column is converted in every row (<see cref="Detection.Chosen"/>
    /// looks it up).
    /// </summary>
    internal static IReadOnlyList<CellRow> Cells { get; } =
    [
        new("cell.value-exclusion.k", TableRow.ValueExclusion, RuleHits.K, TableCell.Silent, D6),
        new("cell.value-exclusion.v", TableRow.ValueExclusion, RuleHits.V, TableCell.ExcludedShape, D6),
        new("cell.value-exclusion.kubernetes", TableRow.ValueExclusion, RuleHits.Kubernetes, TableCell.Silent, D6),
        new("cell.value-exclusion.capability-url", TableRow.ValueExclusion, RuleHits.CapabilityUrl, TableCell.Converted, D6),
        new("cell.value-exclusion.capability-word", TableRow.ValueExclusion, RuleHits.CapabilityWord, TableCell.Converted, D6),
        new("cell.value-exclusion.fallback", TableRow.ValueExclusion, RuleHits.Fallback, TableCell.Silent, D6),
        new("cell.value-exclusion.entropy", TableRow.ValueExclusion, RuleHits.Entropy, TableCell.Silent, D6),
        new("cell.value-exclusion.f", TableRow.ValueExclusion, RuleHits.F, TableCell.ExcludedShape, F),
        new("cell.value-exclusion.chosen", TableRow.ValueExclusion, RuleHits.Chosen, TableCell.Converted, Chosen),

        new("cell.operator-exclusion.k", TableRow.OperatorExclusion, RuleHits.K, TableCell.Silent, D6),
        new("cell.operator-exclusion.v", TableRow.OperatorExclusion, RuleHits.V, TableCell.ExcludedShape, D6),
        new("cell.operator-exclusion.kubernetes", TableRow.OperatorExclusion, RuleHits.Kubernetes, TableCell.ExcludedShape, D6),
        new("cell.operator-exclusion.capability-url", TableRow.OperatorExclusion, RuleHits.CapabilityUrl, TableCell.Suspicious, D6),
        new("cell.operator-exclusion.capability-word", TableRow.OperatorExclusion, RuleHits.CapabilityWord, TableCell.Silent, D6),
        new("cell.operator-exclusion.fallback", TableRow.OperatorExclusion, RuleHits.Fallback, TableCell.Silent, D6),
        new("cell.operator-exclusion.entropy", TableRow.OperatorExclusion, RuleHits.Entropy, TableCell.Suspicious, D6),
        new("cell.operator-exclusion.f", TableRow.OperatorExclusion, RuleHits.F, TableCell.ExcludedShape, F),
        new("cell.operator-exclusion.chosen", TableRow.OperatorExclusion, RuleHits.Chosen, TableCell.Converted, Chosen),

        new("cell.built-in-exclusion.k", TableRow.BuiltInExclusion, RuleHits.K, TableCell.Silent, D6),
        new("cell.built-in-exclusion.v", TableRow.BuiltInExclusion, RuleHits.V, TableCell.ExcludedShape, D6),
        new("cell.built-in-exclusion.kubernetes", TableRow.BuiltInExclusion, RuleHits.Kubernetes, TableCell.ExcludedShape, D6),
        new("cell.built-in-exclusion.capability-url", TableRow.BuiltInExclusion, RuleHits.CapabilityUrl, TableCell.Converted, D6),
        new("cell.built-in-exclusion.capability-word", TableRow.BuiltInExclusion, RuleHits.CapabilityWord, TableCell.Converted, D6),
        new("cell.built-in-exclusion.fallback", TableRow.BuiltInExclusion, RuleHits.Fallback, TableCell.Suspicious, D6),
        new("cell.built-in-exclusion.entropy", TableRow.BuiltInExclusion, RuleHits.Entropy, TableCell.Suspicious, D6),
        new("cell.built-in-exclusion.f", TableRow.BuiltInExclusion, RuleHits.F, TableCell.ExcludedShape, F),
        new("cell.built-in-exclusion.chosen", TableRow.BuiltInExclusion, RuleHits.Chosen, TableCell.Converted, Chosen),

        new("cell.none.k", TableRow.None, RuleHits.K, TableCell.Converted, D6),
        new("cell.none.v", TableRow.None, RuleHits.V, TableCell.Converted, D6),
        new("cell.none.kubernetes", TableRow.None, RuleHits.Kubernetes, TableCell.Converted, D6),
        new("cell.none.capability-url", TableRow.None, RuleHits.CapabilityUrl, TableCell.Converted, D6),
        new("cell.none.capability-word", TableRow.None, RuleHits.CapabilityWord, TableCell.Converted, D6),
        new("cell.none.fallback", TableRow.None, RuleHits.Fallback, TableCell.Suspicious, D6),
        new("cell.none.entropy", TableRow.None, RuleHits.Entropy, TableCell.Suspicious, D6),
        new("cell.none.f", TableRow.None, RuleHits.F, TableCell.Converted, F),
        new("cell.none.chosen", TableRow.None, RuleHits.Chosen, TableCell.Converted, Chosen),
    ];

    private static readonly Dictionary<(TableRow, RuleHits), CellRow> CellIndex = Cells.ToDictionary(c => (c.Row, c.Hit));

    /// <summary>The single hits in <see cref="RuleHits"/>' order (the order the winning cell is looked for in).</summary>
    private static readonly RuleHits[] HitOrder = [.. Enum.GetValues<RuleHits>().Where(h => h is not RuleHits.None)];

    /// <summary>The cell row of one (row, single hit), or null for anything outside the 36.</summary>
    internal static CellRow? CellRowOf(TableRow row, RuleHits hit) => CellIndex.GetValueOrDefault((row, hit));

    /// <summary>
    /// The cell row that gives <paramref name="hits"/> their cell in <paramref name="row"/>: with a
    /// <see cref="RuleHits.Chosen"/> hit the row's chosen cell (brief B6b-3: it is what decides, converted in every row);
    /// otherwise the highest cell over the hits, the first in hit order to reach it. Null when no hit is in the table.
    /// </summary>
    internal static CellRow? WinningCell(TableRow row, RuleHits hits)
    {
        if (hits.HasFlag(RuleHits.Chosen))
            return CellRowOf(row, RuleHits.Chosen);
        CellRow? best = null;
        foreach (var hit in HitOrder)
            if (hits.HasFlag(hit) && CellRowOf(row, hit) is { } cell && (best is null || cell.Cell > best.Cell))
                best = cell;
        return best;
    }

    /// <summary>
    /// The facts of a value scalar with hits (the no-hit case is <see cref="ScalarFacts.HitsNone"/> alone, computed by the
    /// caller before any row). Each fact is today's predicate, unchanged; a fact about the value is false when it is null.
    /// </summary>
    internal static ScalarFacts FactsOf(ScannedScalar s, RuleHits hits, TableRow row, bool settingOutcome, IReadOnlyList<string> lastKeyWords)
    {
        var facts = ScalarFacts.None;
        if (hits == RuleHits.K)
            facts |= ScalarFacts.HitsExactlyK;
        if (row is TableRow.None)
            facts |= ScalarFacts.RowIsNone;
        if (settingOutcome)
            facts |= ScalarFacts.SettingOutcome;
        if (s.Value is not { } value)
            return facts;
        if (SettingValues.IsSetting(value, s.Path, lastKeyWords))
            facts |= ScalarFacts.IsSetting;
        if (Exclusions.IsSecretReference(lastKeyWords, value))
            facts |= ScalarFacts.SecretReference;
        if (Exclusions.IsKeyInASecretName(lastKeyWords, value))
            facts |= ScalarFacts.KeyInASecretName;
        if (Exclusions.IsPlaceholder(value))
            facts |= ScalarFacts.Placeholder;
        if (Exclusions.IsConfigurationWord(value))
            facts |= ScalarFacts.ConfigurationWord;
        if (Exclusions.IsCount(s, lastKeyWords))
            facts |= ScalarFacts.Count;
        if (Exclusions.IsWholeAction(value))
            facts |= ScalarFacts.WholeTemplateAction;
        if (Exclusions.IsDuration(value))
            facts |= ScalarFacts.Duration;
        if (Exclusions.IsQuotedBoolean(s))
            facts |= ScalarFacts.QuotedBoolean;
        return facts;
    }

    private static bool Has(ScalarFacts facts, ScalarFacts fact) => (facts & fact) != 0;

    /// <summary>The setting row's condition (brief B5b item 1): hits exactly K, no exclusion row, a setting outcome, a setting.</summary>
    private static bool IsSettingRow(ScalarFacts f) =>
        Has(f, ScalarFacts.HitsExactlyK) && Has(f, ScalarFacts.RowIsNone) && Has(f, ScalarFacts.SettingOutcome) && Has(f, ScalarFacts.IsSetting);

    private static Judgement Silenced(string silencer) => Judgement.Nothing with { Silencer = silencer };

    private static bool Has(RunFacts run, RunFacts fact) => (run & fact) != 0;

    /// <summary>The setting row's scalar facts, which the revived and chosen-suggestion rows hold too.</summary>
    private static readonly ScalarFacts[] SettingReads = [ScalarFacts.HitsExactlyK, ScalarFacts.RowIsNone, ScalarFacts.SettingOutcome, ScalarFacts.IsSetting];

    private const string SilencerDecided = "decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: "
        + "the silencers' order only chooses the name -v records";

    /// <summary>One K-only silencer row: hits exactly K and its fact.</summary>
    private static OverrideRow Silencer(string silencer, ScalarFacts fact, string source) =>
        new($"override.silence.{silencer}", source + "; " + SilencerDecided, $"Judgement.Nothing with {{ Silencer = {silencer} }}",
            [ScalarFacts.HitsExactlyK, fact], [],
            (f, _) => Has(f, ScalarFacts.HitsExactlyK) && Has(f, fact),
            _ => Silenced(silencer));

    /// <summary>
    /// The override table, in precedence order (today's statement order): first matching row wins; the fall-through is
    /// unreachable (DecisionTableTests enumerates every combination of facts).
    /// </summary>
    internal static IReadOnlyList<OverrideRow> Overrides => OverrideRows;

    /// <summary>The override table itself: an array, so <see cref="Override"/> walks it without an enumerator.</summary>
    private static readonly OverrideRow[] OverrideRows =
    [
        new("override.nothing", D6 + " (no hit: no item; no exclusion row is computed)", "Judgement.Nothing",
            [ScalarFacts.HitsNone], [],
            (f, _) => Has(f, ScalarFacts.HitsNone),
            _ => Judgement.Nothing),
        // Brief B6b-3 (#580), item 1: the passes' re-lookups. The env-name check's fact holds only for a converted split env
        // value (the pass establishes it from the judgement the other run facts give), so it is first: it holds the hits,
        // row and cell of whatever converted the value (the cell's judgement, chosen or not) and leaves it in place.
        new("override.env-name", "B5c D3 (GLM r2 I1: a converted split entry whose name holds a known value)",
            "the cell's judgement with { Action = LeftInPlace, Reason = position, CapabilityUrlCause = false }",
            [], [RunFacts.EnvNameKnown],
            (_, r) => Has(r, RunFacts.EnvNameKnown),
            j => j! with { Action = ItemAction.LeftInPlace, Reason = ItemReasons.Position, CapabilityUrlCause = false }),
        // A chosen value's hits hold Chosen, so they are never exactly K and no K-only row could match; the chosen cell
        // (converted) is the cell's judgement, and a choice prints no capability-url cause.
        new("override.chosen", Chosen, "the cell's judgement with { CapabilityUrlCause = false }",
            [], [RunFacts.Chosen],
            (_, r) => Has(r, RunFacts.Chosen),
            j => j! with { CapabilityUrlCause = false }),
        // A chosen suggestion and a revived setting were settings: the cell's judgement before any silencer (B6b-2 decision
        // 5), so password_ttl: 30s, once revived, converts.
        new("override.chosen-suggestion", Chosen, "the cell's judgement",
            SettingReads, [RunFacts.ChosenSuggestion],
            (f, r) => Has(r, RunFacts.ChosenSuggestion) && IsSettingRow(f),
            j => j!),
        new("override.revived", "B5b item 1 (the fail-closed demotion)", "the cell's judgement",
            SettingReads, [RunFacts.Revived],
            (f, r) => Has(r, RunFacts.Revived) && IsSettingRow(f),
            j => j!),
        // Brief B5b (#557), items 1 and 2: the setting and the reference rows give hits None on purpose: such a value goes to
        // N (whole-token redaction), not S.
        new("override.setting", "B5b item 1", "Judgement(None, None, Silent, Setting) { StoredOutcome = the cell's judgement }",
            SettingReads, [],
            (f, _) => IsSettingRow(f),
            j => new Judgement(RuleHits.None, TableRow.None, TableCell.Silent, ItemAction.Setting, null, false) { StoredOutcome = j }),
        new("override.reference", "B5b item 2; B5f item C.2; decided B6c row 13: the exclusion row isn't read (both routes are "
            + "silent); row 14: it comes before the silencers, so token_key: bearer is recorded as reference",
            "Judgement.Nothing with { Silencer = reference }",
            [ScalarFacts.HitsExactlyK, ScalarFacts.SecretReference, ScalarFacts.KeyInASecretName], [],
            (f, _) => Has(f, ScalarFacts.HitsExactlyK) && (Has(f, ScalarFacts.SecretReference) || Has(f, ScalarFacts.KeyInASecretName)),
            _ => Silenced(Silencers.Reference)),
        Silencer(Silencers.Placeholder, ScalarFacts.Placeholder, "B5b item 5"),
        Silencer(Silencers.ConfigurationWord, ScalarFacts.ConfigurationWord, "B5b item 5; decided B6c: under a PIN word a "
            + "configuration word that is also a setting shape is silenced here"),
        Silencer(Silencers.Count, ScalarFacts.Count, "B5b item 5"),
        Silencer(Silencers.Template, ScalarFacts.WholeTemplateAction, "B5f item E"),
        Silencer(Silencers.Duration, ScalarFacts.Duration, "B5f item D.1"),
        Silencer(Silencers.QuotedBoolean, ScalarFacts.QuotedBoolean, "B5f item D.3"),
        new("override.keep", D6 + " (no override applies: the cell's judgement stands)",
            "the cell's judgement",
            [
                ScalarFacts.HitsNone, ScalarFacts.HitsExactlyK, ScalarFacts.RowIsNone, ScalarFacts.SettingOutcome, ScalarFacts.IsSetting,
                ScalarFacts.SecretReference, ScalarFacts.KeyInASecretName, ScalarFacts.Placeholder, ScalarFacts.ConfigurationWord,
                ScalarFacts.Count, ScalarFacts.WholeTemplateAction, ScalarFacts.Duration, ScalarFacts.QuotedBoolean,
            ],
            [],
            // Today's rules: hits present and not exactly K; or exactly K, and neither the setting rule (row none, a setting
            // outcome, a setting), nor a reference or key-in-a-Secret name, nor any K-only silencer holds.
            (f, _) => !Has(f, ScalarFacts.HitsNone)
                && (!Has(f, ScalarFacts.HitsExactlyK)
                    || (!(Has(f, ScalarFacts.RowIsNone) && Has(f, ScalarFacts.SettingOutcome) && Has(f, ScalarFacts.IsSetting))
                        && !Has(f, ScalarFacts.SecretReference) && !Has(f, ScalarFacts.KeyInASecretName)
                        && !Has(f, ScalarFacts.Placeholder) && !Has(f, ScalarFacts.ConfigurationWord) && !Has(f, ScalarFacts.Count)
                        && !Has(f, ScalarFacts.WholeTemplateAction) && !Has(f, ScalarFacts.Duration)
                        && !Has(f, ScalarFacts.QuotedBoolean))),
            j => j!),
        new("override.fall-through", "B6b-2 (unreachable: DecisionTableTests decides every combination of facts by an earlier row)",
            "none: throws", [], [],
            (_, _) => true,
            _ => throw new InvalidOperationException("extract's override table reached its fall-through row")),
    ];

    /// <summary>The first override row whose condition holds for <paramref name="facts"/> and <paramref name="run"/>.</summary>
    internal static OverrideRow Override(ScalarFacts facts, RunFacts run)
    {
        for (var k = 0; k < OverrideRows.Length; k++)
            if (OverrideRows[k].Condition(facts, run))
                return OverrideRows[k];
        throw new InvalidOperationException("extract's override table has no fall-through row");
    }
}
