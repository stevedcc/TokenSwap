using SecretLocator;

namespace TswapCore.Extract;

/// <summary>
/// Brief B5g (#557), item 0: where the value an F hit equals is stored in this run: its file's display path, and the
/// line and column of the scalar (as read). Never a value.
/// </summary>
public sealed record EqualValueAt(RedactedText Path, int Line, int Column)
{
    public override string ToString() => $"EqualValueAt(line {Line} column {Column})";
}

/// <summary>
/// Brief B5g (#557), item 0: why an item is one, or why a value a rule hit is not (<see cref="Silencer"/> or an
/// exclusion row): what <c>tswap -v extract</c> prints. Every text in it is rendered (<see cref="RedactedText"/>): key
/// words and exclusion words through the key-path redaction, a vault name through the vault matcher and D7. It names
/// rules only, never a value or any part of one (no prefix V matched, no URL or host C found, no length).
/// </summary>
public sealed record Explanation(RuleHits Hits, IReadOnlyList<RedactedText> KeyWords, TableRow Row)
{
    /// <summary>The exclusion row's key word (operator or built-in rows), rendered; null for none or a value exclusion.</summary>
    public RedactedText? ExclusionWord { get; init; }

    /// <summary>A built-in exclusion by the last word (false: by <c>existing</c> anywhere in the last key).</summary>
    public bool ExclusionLastWord { get; init; }

    /// <summary>The F hit's value as this run stores it elsewhere (the first other scalar storing it).</summary>
    public EqualValueAt? EqualTo { get; init; }

    /// <summary>The F hit's value as the vault holds it: the secret's name, rendered as an item's name is.</summary>
    public RedactedText? EqualToVault { get; init; }

    /// <summary>
    /// The final review's fix 2: a setting the demotion revived by a value this run stores or flags: where the first
    /// scalar holding that value is (never the value).
    /// </summary>
    public EqualValueAt? RevivedBy { get; init; }

    /// <summary>The final review's fix 2: a setting the demotion revived by a vault value: the secret's name, rendered.</summary>
    public RedactedText? RevivedByVault { get; init; }

    /// <summary>#580: a suggestion chosen with <c>--convert</c> by its ID: its hits are the suggestion's own, so they don't say it.</summary>
    public bool ChosenByConvert { get; init; }

    /// <summary>The K-only silencer that silenced the value (<see cref="Silencers"/>), or null.</summary>
    public string? Silencer { get; init; }

    /// <summary>
    /// What else made the item, for an item no rule hit decides alone (<see cref="Bases"/>), or null: a setting, a
    /// comment, an elsewhere repeat, a text block, an undecodable JSON string, or (item 1) a short or numeric repeat.
    /// </summary>
    public string? Basis { get; init; }

    /// <summary>
    /// Brief B6b-3 (#580), item 2: the cell row of the table's judgement (<see cref="ScalarDecision.CellId"/>) when the
    /// table decided, or a pass re-made a table judgement; null otherwise.
    /// </summary>
    public string? CellRow { get; init; }

    /// <summary>Brief B6b-3 (#580), item 2: the table's override row for the scalar (its re-lookup), or null with none.</summary>
    public string? OverrideRow { get; init; }

    /// <summary>Brief B6b-3 (#580), item 2: what decided the final outcome (<see cref="Deciders"/>): a row id, a pass id or a judge id.</summary>
    public string DecidedBy { get; init; } = "";

    /// <summary>
    /// Brief B6b-3 (#580), item 2: the scalar facts and run facts that held (<see cref="ScalarDecision.FactNames"/>), when the
    /// decider is an override row other than <c>override.nothing</c> or a cell row is named; null otherwise.
    /// </summary>
    public IReadOnlyList<string>? Facts { get; init; }

    public override string ToString() => $"Explanation({Hits}, {Row}, {KeyWords.Count} key words, {Basis ?? "hits"})";

    /// <summary>The stable names of the bases (<c>--json</c>'s <c>basis</c>).</summary>
    public static class Bases
    {
        public const string Setting = "setting";
        public const string Comment = "comment";
        public const string Elsewhere = "elsewhere";
        public const string EmbeddedConfig = "embedded-config";
        public const string Undecodable = "undecodable";
        public const string ShortRepeat = "short-repeat";
    }

    /// <summary>The hits in print order with their stable lower-case names (<c>--json</c>'s <c>hits</c>).</summary>
    public static readonly IReadOnlyList<(RuleHits Hit, string Name)> HitNames =
    [
        (RuleHits.K, "k"), (RuleHits.V, "v"), (RuleHits.Entropy, "entropy"), (RuleHits.Kubernetes, "kubernetes"),
        (RuleHits.CapabilityUrl, "capability-url"), (RuleHits.CapabilityWord, "capability-word"), (RuleHits.Fallback, "fallback"),
        (RuleHits.F, "f"), (RuleHits.Chosen, "chosen"),
    ];

    /// <summary>This explanation's hits' names, in print order.</summary>
    public IReadOnlyList<string> HitList => [.. HitNames.Where(h => Hits.HasFlag(h.Hit)).Select(h => h.Name)];

    /// <summary>A table row's stable name (<c>--json</c>'s <c>row</c>).</summary>
    public static string RowName(TableRow row) => row switch
    {
        TableRow.ValueExclusion => "value-exclusion",
        TableRow.OperatorExclusion => "operator-exclusion",
        TableRow.BuiltInExclusion => "built-in-exclusion",
        _ => "none",
    };

    private static readonly Dictionary<string, string> SilencerTexts = new(StringComparer.Ordinal)
    {
        [Silencers.Placeholder] = "a placeholder",
        [Silencers.ConfigurationWord] = "a configuration word",
        [Silencers.Count] = "a count under a quantity word",
        [Silencers.Template] = "a template action",
        [Silencers.Duration] = "a duration",
        [Silencers.QuotedBoolean] = "a quoted boolean",
        [Silencers.Reference] = "a reference to a Secret or to a key in one",
    };

    private static readonly Dictionary<string, string> BasisTexts = new(StringComparer.Ordinal)
    {
        [Bases.Setting] = "read as a setting (a setting word in the key and a setting's shape)",
        [Bases.Comment] = "a secret's shape or a capability URL in the comment",
        [Bases.Elsewhere] = "holds a value this run or the vault stores",
        [Bases.EmbeddedConfig] = "a text block that reads as configuration, with a key that may name a secret",
        [Bases.Undecodable] = "a JSON string that can't be decoded",
        [Bases.ShortRepeat] = "short or all digits, so this repeat isn't converted on that match alone",
    };

    /// <summary>
    /// The explanation as one rendered component: the rules in print order, joined by <c>; </c>, each file-derived part
    /// (a key word, an exclusion word, a path, a vault name) as it was rendered. Generated text otherwise.
    /// </summary>
    public RedactedText Text()
    {
        var parts = new List<RedactedPart>();
        void Clause(params object[] pieces)
        {
            if (parts.Count > 0)
                parts.Add(new(RedactedPartKind.Generated, "; "));
            foreach (var piece in pieces)
            {
                if (piece is RedactedText text)
                    parts.AddRange(text.Parts);
                else
                    parts.Add(new(RedactedPartKind.Generated, (string)piece));
            }
        }
        if (Hits.HasFlag(RuleHits.K))
        {
            var pieces = new List<object> { KeyWords.Count == 1 ? "key word " : "key words " };
            for (var i = 0; i < KeyWords.Count; i++)
            {
                if (i > 0)
                    pieces.Add(", ");
                pieces.Add("\"");
                pieces.Add(KeyWords[i]);
                pieces.Add("\"");
            }
            pieces.Add(KeyWords.Count == 0 ? "(K)" : " (K)");
            Clause([.. pieces]);
        }
        if (Hits.HasFlag(RuleHits.V))
            Clause("a secret's known shape (V)");
        if (Hits.HasFlag(RuleHits.Entropy))
            Clause("random-looking value (entropy)");
        if (Hits.HasFlag(RuleHits.Kubernetes))
            Clause("Kubernetes Secret data");
        if (Hits.HasFlag(RuleHits.CapabilityUrl))
            Clause("capability URL (C)");
        if (Hits.HasFlag(RuleHits.CapabilityWord))
            Clause("a URL or host under a capability word (C)");
        if (Hits.HasFlag(RuleHits.Fallback))
            Clause("a capability key (fallback)");
        if (Hits.HasFlag(RuleHits.F))
        {
            if (EqualTo is { } at)
                Clause("equal to the value stored at ", at.Path, $":{at.Line}:{at.Column}");
            if (EqualToVault is { } name)
                Clause("equal to a vault value (", name, ")");
            if (EqualTo is null && EqualToVault is null)
                Clause("equal to a stored value");
        }
        if (Hits.HasFlag(RuleHits.Chosen) || ChosenByConvert)
            Clause("chosen with --convert");
        if (RevivedBy is { } by)
            Clause("revived from a setting: holds the value at ", by.Path, $":{by.Line}:{by.Column}");
        if (RevivedByVault is { } vaultName)
            Clause("revived from a setting: holds a vault value (", vaultName, ")");
        switch (Row)
        {
            case TableRow.ValueExclusion:
                Clause("excluded: a value exclusion");
                break;
            case TableRow.OperatorExclusion:
                Clause(ExclusionWord is { } op ? ["excluded: operator exclude_keys \"", op, "\""] : ["excluded: operator exclude_keys"]);
                break;
            case TableRow.BuiltInExclusion:
                var kind = ExclusionLastWord ? "excluded: built-in last word \"" : "excluded: built-in word \"";
                Clause(ExclusionWord is { } word ? [kind, word, "\""] : ["excluded: built-in key exclusion"]);
                break;
        }
        if (Silencer is { } silencer)
            Clause("a K-only silencer: " + SilencerTexts[silencer]);
        if (Basis is { } basis)
            Clause(BasisTexts[basis]);
        if (parts.Count == 0)
            Clause("no rule");
        // Brief B6b-3 (#580), item 2: the rows that decided, on the same line (fixed ids, never a value).
        parts.Add(new(RedactedPartKind.Generated, "; rows: " + (CellRow is { } cell ? cell + " > " : "") + DecidedBy));
        return OutputRedaction.FromParts(MergeGenerated(parts));
    }

    /// <summary>Adjacent generated parts as one (a template hole holds one component either way).</summary>
    private static List<RedactedPart> MergeGenerated(List<RedactedPart> parts)
    {
        var merged = new List<RedactedPart>();
        foreach (var part in parts)
        {
            if (merged.Count > 0 && merged[^1].Kind == part.Kind && part.Kind is RedactedPartKind.Generated)
                merged[^1] = merged[^1] with { Text = merged[^1].Text + part.Text };
            else
                merged.Add(part);
        }
        return merged;
    }
}

/// <summary>
/// Brief B5g (#557), item 0: a value scalar a rule hit that ended with no item (a K-only silencer, or an exclusion row
/// whose cell is silent): where it is and why. Never its value.
/// </summary>
public sealed record SilencedValue(ScannedFile File, int Line, int Column, RedactedText KeyPathText, int Document, int Duplicate, Explanation Why)
{
    public override string ToString() => $"SilencedValue(line {Line} column {Column}, {Why})";
}
