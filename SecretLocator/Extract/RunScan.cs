using System.Text;

namespace TswapCore.Extract;

/// <summary>One scalar of a run over several texts: its first judgement, then the run's (<see cref="RunScan.JudgeRepeats"/>).</summary>
public sealed class RunScalar(ScannedScalar scalar, ScalarContext? context, DetectionRules rules, Judgement judgement)
{
    public ScannedScalar Scalar { get; } = scalar;

    /// <summary>What a value scalar was judged with (required); null for a key.</summary>
    public ScalarContext? Context { get; } = scalar.IsKey ? context : context ?? throw new ArgumentNullException(nameof(context));

    /// <summary>The rules of its text.</summary>
    public DetectionRules Rules { get; } = rules;

    public Judgement Judgement { get; internal set; } = judgement;

    /// <summary>
    /// Brief B5g (#557), item 1: a value the pass judged again whose judgement before it stored nothing (a silenced K hit
    /// and a setting count as nothing) and whose hits hold no V, entropy, Kubernetes or C hit.
    /// </summary>
    public bool PureRepeat { get; internal set; }

    /// <summary>The first other scalar the run stores the same value at; null when only the host holds it, or nothing does.</summary>
    public RunScalar? EqualTo { get; internal set; }

    /// <summary>The host's name for the same value, when it holds it.</summary>
    public string? EqualToHost { get; internal set; }

    public override string ToString() => $"RunScalar({Scalar}, {Judgement})";
}

/// <summary>
/// What a run over several texts adds to their first judgements (stage B of docs/design/2026-12-secretlocator-plan.md, cut
/// B7): a value equal to one the run stores, or to one its host holds, is a secret wherever it stands. A setting that only
/// holds such a value inside a longer text is the host's to find: that takes the host's own matching.
/// </summary>
public static class RunScan
{
    /// <summary>
    /// D4: the run-wide F pass. A value scalar whose whole stored value (D5) the host holds, or the run stores at another
    /// scalar, gets F and is judged again; a key the same. One pass: an F hit adds no new value.
    /// </summary>
    /// <param name="scalars">
    /// Every text's scalars, in the run's order. One the host keeps only as part of another (a value inside an embedded
    /// configuration block) is left out: it is no item, so the pass has nothing to judge.
    /// </param>
    /// <param name="heldByHost">The host's name for a value it holds whole, or null.</param>
    public static void JudgeRepeats(IReadOnlyList<RunScalar> scalars, Func<string, string?> heldByHost)
    {
        ArgumentNullException.ThrowIfNull(scalars);
        ArgumentNullException.ThrowIfNull(heldByHost);
        // The values this run stores (each stored item's stored value), with the scalars storing them in order, so a scalar
        // is never F by its own value. Brief B5g (#557), item 0: the first other one is the explanation's reference.
        var stored = new Dictionary<string, List<RunScalar>>(StringComparer.Ordinal);
        foreach (var j in scalars)
            if (StoredBy(j) is { } value)
            {
                if (!stored.TryGetValue(value, out var at))
                    stored[value] = at = [];
                at.Add(j);
            }
        foreach (var j in scalars)
        {
            var own = StoredBy(j) is not null;
            if (j.Scalar.IsKey)
            {
                if (j.Scalar.Value is { } text && IsRepeat(j, text, own))
                    j.Judgement = Detection.JudgeKey(j.Scalar, j.Rules, f: true);
                continue;
            }
            if (StoredValueOf(j.Scalar, j.Context!, j.Rules) is { } value && IsRepeat(j, value, own))
            {
                // Brief B5g (#557), item 1: whether it would be stored without its F hit (judged before F, from its own hits).
                var first = j.Judgement;
                j.Judgement = Detection.Judge(j.Scalar, j.Context!, j.Rules, f: true);
                j.PureRepeat = !first.Stored && (j.Judgement.Hits & ShortValues.ShapeHits) == 0;
            }
        }

        bool IsRepeat(RunScalar j, string value, bool own)
        {
            if (value.Length == 0)
                return false;
            var stores = stored.GetValueOrDefault(value);
            var held = heldByHost(value);
            if ((stores?.Count ?? 0) - (own ? 1 : 0) <= 0 && held is null)
                return false;
            j.EqualTo = stores?.Find(other => !ReferenceEquals(other, j));
            j.EqualToHost = held;
            return true;
        }
    }

    private static string? StoredBy(RunScalar j) => StoredBy(j.Scalar, j.Context, j.Judgement, j.Rules);

    /// <summary>The value a judgement stores, or null: a stored value item's stored value (D5), a key item's text.</summary>
    public static string? StoredBy(ScannedScalar scalar, ScalarContext? context, Judgement judgement, DetectionRules rules)
    {
        if (scalar.IsKey)
            return judgement.IsItem && judgement.Action is ItemAction.LeftInPlace ? scalar.Value : null;
        return judgement.Stored ? StoredValueOf(scalar, context!, rules) : null;
    }

    /// <summary>
    /// D5: the value a value scalar's item stores: for a <c>data:</c> value of a Kubernetes Secret its strict base64
    /// decoding when that is text the host accepts (non-empty, at most <see cref="DetectionRules.MaxValueLength"/> characters, no U+0000:
    /// B3a's fail-closed addition of import's NUL rule), otherwise the scalar's value as written.
    /// </summary>
    public static string? StoredValueOf(ScannedScalar scalar, ScalarContext context, DetectionRules rules) =>
        DecodedData(scalar, context, rules) ?? scalar.Value;

    /// <summary>D5's decoded value of a <c>data:</c> scalar, or null when it is stored as written (or isn't one).</summary>
    public static string? DecodedData(ScannedScalar scalar, ScalarContext context, DetectionRules rules)
    {
        if (!context.KubernetesSecret || !Detection.IsKubernetesDataPath(scalar.Path, out var underData) || !underData
            || scalar.Value is not { } value)
            return null;
        return StrictBase64Utf8(value) is { Length: > 0 } decoded && decoded.Length <= rules.MaxValueLength && !decoded.Contains('\0') ? decoded : null;
    }

    /// <summary>A <c>data:</c> value's strict base64 decoding (RFC 4648 with padding, no white space), when valid UTF-8.</summary>
    public static string? StrictBase64Utf8(string value)
    {
        if (value.Length == 0 || value.Length % 4 != 0 || value.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=')))
            return null;
        try
        {
            var bytes = Convert.FromBase64String(value);
            return new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (Exception ex) when (ex is FormatException or DecoderFallbackException)
        {
            return null;
        }
    }
}
