namespace TswapTests.Extract.Harness.Frozen;

using TswapCore.Extract;
using CellRow = global::TswapCore.Extract.DecisionTable.CellRow;
using OverrideRow = global::TswapCore.Extract.DecisionTable.OverrideRow;

/// <summary>
/// Brief B6b-2 (#580): a value scalar's judgement as data. Two lookups: the cell table (D6's table, one row per exclusion
/// row and single hit) gives the cell, which <c>Detection.Outcome</c> turns into the cell's judgement; the override table
/// decides the final judgement from the scalar's facts and that judgement, first matching row in order. Each row has a
/// stable id, its source (the brief and decision that made it, the owner's of brief B6c included) and its output.
/// </summary>
internal static class DecisionTable
{

    /// <summary>
    /// Brief B6b-2 (#580): when set, <see cref="Detection.Judge"/> hands it every value scalar's decision, and
    /// <see cref="Detection.Relook"/> every re-lookup (brief B6b-3) (the harness's property and the differential's failure
    /// report). Null in production: nothing is recorded.
    /// </summary>
    internal static Action<ScalarDecision>? DecidedForTests;

    private const string D6 = "T72b D6";
    private const string F = "B3a D4 (F takes V's column)";
    /// <summary>Brief B6b-3 (#580), item 1 decision 4: a chosen value is converted whatever its row (B5d decision 4).</summary>
    private const string Chosen = "B5d decision 4";

    /// <summary>
    /// D6's table as data: 4 rows × 9 hits, no wildcard. Any other (row, hits) input (no hit, or several flags at once) is
    /// silent (<see cref="Detection.CellOf"/>, the orchestrator's ruling in B6b-2's final review). The old switch's wildcard
    /// arms gave other results there, for inputs no caller passes: 1006 of the 2048 (row, any combination of the 9 flags)
    /// inputs differed from it, 503 of 512 under the built-in exclusion (it gave suspicious) and 503 of 512 under no exclusion
    /// (converted), none under the other two rows. Brief B6b-3 (#580), item 1 decision 4: the Chosen column is converted in
    /// every row (<see cref="Detection.Chosen"/> looks it up), which the old switch gave only under no exclusion, so 1009
    /// differ: 1, 1, 504 and 503 (DecisionTableTests pins both).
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
        if (SettingShapes.IsSetting(value, s.Path, lastKeyWords))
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
