using System.Text.Json;
using SecretLocator;
using TswapCore.Extract;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 1: what a corpus reached. Each outcome adds the features it shows (every <see cref="RuleHits"/>
/// flag, every <see cref="TableRow"/>, every K-only silencer, the Setting rule, Secret references, the F re-judge, the
/// demotion's revival by a run value and by a vault value, <c>Chosen</c>, B5g's held repeats, the D3.2 set-aside path,
/// <c>elsewhere</c> listings, the undecodable-JSON path, embedded configuration blocks and the env-name check), counted.
/// </summary>
internal sealed class Coverage
{
    public SortedDictionary<string, int> Counts { get; } = new(StringComparer.Ordinal);

    /// <summary>
    /// The features only a --convert by full location reaches: a <see cref="RuleHits.Chosen"/> hit comes from that form alone
    /// (ExtractConversion; a suggestion chosen by ID gets its stored outcome back), and the form is POSIX-only
    /// (<c>ConvertRequest.Parse</c> takes a location only when it starts with <c>/</c>), so off Unix the generator never makes it.
    /// </summary>
    public static readonly IReadOnlyList<string> LocationOnly = ["hit:" + RuleHits.Chosen, "chosen"];

    /// <summary>Every feature the coverage assertion requires on Unix (<paramref name="unix"/>) or off it (no <see cref="LocationOnly"/>).</summary>
    public static IEnumerable<string> Required(bool unix = true) => AllRequired().Where(f => unix || !LocationOnly.Contains(f));

    private static IEnumerable<string> AllRequired()
    {
        foreach (var hit in Enum.GetValues<RuleHits>().Where(h => h is not RuleHits.None))
            yield return "hit:" + hit;
        foreach (var row in Enum.GetValues<TableRow>())
            yield return "row:" + row;
        // Every K-only silencer the code names (Silencers' constants), so a new one is required as a new flag or row is.
        foreach (var silencer in typeof(Silencers).GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
                     .Where(f => f.IsLiteral && f.FieldType == typeof(string)).Select(f => (string)f.GetRawConstantValue()!))
            yield return "silencer:" + silencer;
        foreach (var feature in new[] { "setting", "secret-reference", "f-rejudge", "revived-by-run", "revived-by-vault", "chosen",
                     "chosen-suggestion", "held-repeat", "set-aside", "elsewhere", "undecodable-json", "embedded-config", "env-name-check" })
            yield return feature;
    }

    private void Add(string feature) => Counts[feature] = Counts.GetValueOrDefault(feature) + 1;

    public void Add(PipelineOutcome outcome)
    {
        if (outcome.Result is not { } result)
        {
            Add("refusal");
            return;
        }
        foreach (var file in outcome.Judged)
            foreach (var j in file.Scalars)
            {
                foreach (var judgement in new[] { j.Judgement, j.Judgement.StoredOutcome }.OfType<Judgement>())
                {
                    foreach (var hit in Enum.GetValues<RuleHits>().Where(h => h is not RuleHits.None && judgement.Hits.HasFlag(h)))
                        Add("hit:" + hit);
                    if (judgement.Hits is not RuleHits.None)
                        Add("row:" + judgement.Row);
                }
                if (j.Judgement.Silencer is { } silencer)
                {
                    Add("silencer:" + silencer);
                    if (silencer is Silencers.Reference)
                        Add("secret-reference");
                }
                if (j.Judgement.Action is ItemAction.Setting)
                    Add("setting");
                if (j.Judgement.Hits.HasFlag(RuleHits.F))
                    Add("f-rejudge");
                if (j.RevivedBy is not null)
                    Add("revived-by-run");
                if (j.RevivedByVault is not null)
                    Add("revived-by-vault");
                if (j.Judgement.Hits.HasFlag(RuleHits.Chosen))
                    Add("chosen");
                if (j.ChosenByConvert && !j.Judgement.Hits.HasFlag(RuleHits.Chosen))
                    Add("chosen-suggestion");
                // The env-name check is the only rule that leaves a split entry in place for its position.
                if (j.Scalar.Env is not null && j.Scalar.Position is ScalarPosition.EnvEntry && j.Judgement.Action is ItemAction.LeftInPlace
                    && j.Judgement.Reason is ItemReasons.Position)
                    Add("env-name-check");
                if (j.MemberOnly)
                    Add("embedded-member");
            }
        foreach (var item in result.Items)
        {
            if (item.HeldRepeat)
                Add("held-repeat");
            if (item.SetAsideOn is not null)
                Add("set-aside");
            if (item.Reason is ItemReasons.Elsewhere)
                Add("elsewhere");
            if (item.Reason == EmbeddedConfig.Reason)
                Add("embedded-config");
            if (item.Action is ItemAction.Suspicious && item.Scalar is { Value: null, JsonType: JsonTokenType.String or JsonTokenType.PropertyName })
                Add("undecodable-json");
            Add("action:" + item.Action);
            if (item.Reason is { } reason)
                Add("reason:" + reason);
        }
        foreach (var s in result.Silenced)
            Add("silenced");
    }

    /// <summary>The required features the corpus never reached.</summary>
    public IReadOnlyList<string> Missing(bool unix) => [.. Required(unix).Where(f => Counts.GetValueOrDefault(f) == 0)];

    public string Text() => string.Join(", ", Counts.Select(kv => $"{kv.Key} {kv.Value}"));
}
