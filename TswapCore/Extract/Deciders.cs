namespace TswapCore.Extract;

/// <summary>
/// Brief B6b-3 (#580), item 2: what decided an item's final outcome, as <c>tswap -v extract</c> names it: an override row of
/// <see cref="DecisionTable"/> (its id), a pass that stays outside the table (a <c>pass.*</c> id), or <c>judge.key</c> or
/// <c>judge.comment</c> for a key or comment item no pass decided. <see cref="Of"/> is the one place a pass id is chosen.
/// Names only, never a value.
/// </summary>
public static class Deciders
{
    /// <summary>Pass 7: an embedded configuration block's suspicious item (<c>EmbeddedConfig.Judge</c>).</summary>
    public const string EmbeddedConfig = "pass.embedded-config";
    /// <summary>Pass 8: a short or numeric pure repeat listed as an elsewhere item (brief B5g item 1).</summary>
    public const string HeldRepeat = "pass.held-repeat";
    /// <summary>Pass 9: a value a merge set aside, left in place (brief B3a D3.2).</summary>
    public const string SetAside = "pass.set-aside";
    /// <summary>Pass 10: a real run's setting attached as a field (brief B3b D3).</summary>
    public const string Attached = "pass.attached";
    /// <summary>Pass 11: the plain-type checks' <c>type-conflict</c>.</summary>
    public const string TypeConflict = "pass.type-conflict";
    /// <summary>Passes 11 and 12: the plain-type checks' or the style trial's <c>style-not-exact</c> (identical items).</summary>
    public const string StyleNotExact = "pass.style-not-exact";
    /// <summary>Pass 13: the elsewhere scan's item.</summary>
    public const string Elsewhere = "pass.elsewhere";
    /// <summary>Pass 13: the elsewhere scan's item for a JSON string that can't be decoded (brief B4b D7).</summary>
    public const string Undecodable = "pass.undecodable";
    /// <summary>Pass 15: the file changed before the write.</summary>
    public const string Changed = "pass.changed";
    /// <summary>Pass 15: the write failed.</summary>
    public const string WriteFailed = "pass.write-failed";
    /// <summary>A key item no pass decided (<c>Detection.JudgeKey</c>, outside the table).</summary>
    public const string Key = "judge.key";
    /// <summary>A comment item no pass decided (<c>Detection.JudgeComments</c>, outside the table).</summary>
    public const string Comment = "judge.comment";

    /// <summary>Every id outside the table, the pass ids first, in pass order.</summary>
    public static IReadOnlyList<string> Ids { get; } =
        [EmbeddedConfig, HeldRepeat, SetAside, Attached, TypeConflict, StyleNotExact, Elsewhere, Undecodable, Changed, WriteFailed, Key, Comment];

    /// <summary>
    /// The passes that re-make an item that had a table judgement before: the item names that judgement's cell row too.
    /// </summary>
    private static readonly HashSet<string> KeepTheCellRow = new(StringComparer.Ordinal)
        { HeldRepeat, SetAside, Attached, TypeConflict, StyleNotExact, Changed, WriteFailed };

    /// <summary>
    /// The decider of <paramref name="item"/>'s final outcome: the last pass that re-made it, else <c>judge.comment</c> or
    /// <c>judge.key</c>, else the table's override row (<paramref name="why"/>'s <see cref="Explanation.OverrideRow"/>).
    /// Neither a reason nor an action alone decides it: <c>not-storable</c> is the set-aside's only with
    /// <see cref="ExtractItem.SetAsideOn"/>, and <c>elsewhere</c> is the held repeat's with <see cref="ExtractItem.HeldRepeat"/>.
    /// </summary>
    public static string Of(ExtractItem item, Explanation why) =>
        item.Reason switch
        {
            ItemReasons.Changed => Changed,
            ItemReasons.WriteFailed => WriteFailed,
            ItemReasons.Elsewhere => item.HeldRepeat ? HeldRepeat : Elsewhere,
            _ when item.Action is ItemAction.Attached => Attached,
            ItemReasons.StyleNotExact => StyleNotExact,
            ItemReasons.TypeConflict => TypeConflict,
            _ when item.SetAsideOn is not null => SetAside,
            _ when why.Basis is Explanation.Bases.Undecodable => Undecodable,
            _ when item.Reason == global::TswapCore.Extract.EmbeddedConfig.Reason => EmbeddedConfig,
            _ when item.Source is ItemSource.Comment => Comment,
            _ when item.Source is ItemSource.Key => Key,
            _ => why.OverrideRow ?? throw new InvalidOperationException("A value item without its table decision."),
        };

    /// <summary>
    /// <paramref name="why"/> naming what decided: the table's rows from <paramref name="decision"/> (the scalar looked up
    /// again with its run facts; null for an item with no value scalar's decision), the decider (<see cref="Of"/>), the cell
    /// row when the table decided or when a pass re-made a table judgement, and the facts when the decider is an override
    /// row other than <c>override.nothing</c> or a cell row is named.
    /// </summary>
    internal static Explanation Named(ExtractItem item, Explanation why, ScalarDecision? decision)
    {
        why = why with { OverrideRow = decision?.Override.Id };
        var decider = Of(item, why);
        return Rows(why, decider, decision, decider == decision?.Override.Id || KeepTheCellRow.Contains(decider));
    }

    /// <summary>A silenced value's explanation: the table decided it (<paramref name="decision"/>, its re-lookup).</summary>
    internal static Explanation Named(Explanation why, ScalarDecision decision) =>
        Rows(why with { OverrideRow = decision.Override.Id }, decision.Override.Id, decision, true);

    private static Explanation Rows(Explanation why, string decider, ScalarDecision? decision, bool cell)
    {
        var cellRow = cell ? decision?.Cell?.Id : null;
        var facts = decision is { } d && (cellRow is not null || (decider == d.Override.Id && decider != "override.nothing"))
            ? FactNames(d.Facts, d.Run) : null;
        return why with { DecidedBy = decider, CellRow = cellRow, Facts = facts };
    }

    /// <summary>
    /// The item's explanation as rendered: its decider again (<see cref="Of"/>), since the write's outcome (pass 15) exists
    /// only after the scan. An explanation nothing named (<see cref="Explanation.DecidedBy"/> empty: only the test harness's
    /// frozen copy makes one) is rendered as it is.
    /// </summary>
    public static Explanation Rendered(ExtractItem item, Explanation why) =>
        why.DecidedBy is "" ? why : why with { DecidedBy = Of(item, why) };

    /// <summary>
    /// The facts that held, by name (an enum member's name in lower case with hyphens between words), in the enums' order,
    /// scalar facts first.
    /// </summary>
    internal static IReadOnlyList<string> FactNames(ScalarFacts facts, RunFacts run) =>
        [.. Enum.GetValues<ScalarFacts>().Where(f => f is not ScalarFacts.None && facts.HasFlag(f)).Select(f => FactName(f.ToString())),
            .. Enum.GetValues<RunFacts>().Where(f => f is not RunFacts.None && run.HasFlag(f)).Select(f => FactName(f.ToString()))];

    /// <summary>A member name in lower case with hyphens between words (<c>HitsExactlyK</c>: <c>hits-exactly-k</c>).</summary>
    internal static string FactName(string member) =>
        string.Concat(member.Select((c, i) => char.IsUpper(c) && i > 0 ? "-" + char.ToLowerInvariant(c) : char.ToLowerInvariant(c).ToString()));
}
