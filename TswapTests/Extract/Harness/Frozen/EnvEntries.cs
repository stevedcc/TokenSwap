using System.Text.RegularExpressions;

namespace TswapTests.Extract.Harness.Frozen;

using TswapCore.Extract;

/// <summary>
/// Brief B5c (#557 finding 3), D3: a Compose list entry <c>NAME=value</c> under <c>environment</c> or <c>build.args</c>
/// is judged as <c>NAME: value</c> would be in a mapping, with the key path <c>...environment.NAME</c>, unless its name
/// may be a value or splitting would drop a V hit (then it is kept whole, as at cbcc4e2). The reader is untouched: only
/// extract's scan sees the split scalar. Nothing here prints or keeps a value.
/// </summary>
internal static class EnvEntries
{
    private static readonly Regex Entry = new(@"\A(?<name>[A-Za-z_][A-Za-z0-9_.-]*)=(?<value>.*)\z",
        RegexOptions.Singleline | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    /// <summary>
    /// D3: the scalar and judgement a value scalar is reported with: the split scalar and its judgement for a qualifying
    /// entry that isn't kept whole, otherwise <paramref name="s"/> and <see cref="Detection.Judge"/>'s judgement of it.
    /// </summary>
    internal static (ScannedScalar Scalar, Judgement Judgement) Judge(ScannedScalar s, ScalarContext context, DetectionRules rules)
    {
        var whole = Detection.Judge(s, context, rules);
        if (Split(s, context) is not { } entry)
            return (s, whole);
        var (split, name) = entry;
        // Kept whole, rule 1 (GLM r1 C1): the name may be a value, as a mapping key with that text would be.
        if (Detection.JudgeKey(s with { IsKey = true, Value = name, Style = ScannedStyle.Plain }, rules).IsItem)
            return (s, whole);
        var judged = Detection.Judge(split, context, rules);
        // Kept whole, rule 2 (GLM r1 C6, r3 ruling): splitting would drop a V hit on a name that isn't a key word.
        if (whole.Hits.HasFlag(RuleHits.V) && judged.Action is ItemAction.None or ItemAction.Suspicious
            && !KeyWords.Hits(KeyWords.Words(name), rules.KeyWords) && !Exclusions.IsValueExclusion(split))
            return (s, whole);
        return (split, judged);
    }

    /// <summary>Brief B5d (#557), decision 3: <paramref name="s"/> is a list-form env entry (split or kept whole).</summary>
    internal static bool IsEntry(ScannedScalar s, ScalarContext context) => Split(s, context) is not null;

    /// <summary>D3's qualification and split, or null when <paramref name="s"/> isn't a qualifying entry.</summary>
    private static (ScannedScalar Split, string Name)? Split(ScannedScalar s, ScalarContext context)
    {
        if (context.Format is not InputFormat.Yaml || context.YamlText is not { } text)
            return null;
        if (s.IsKey || s.Tag is not null || s.Anchor is not null || s.Value is not { } value)
            return null;
        if (s.Style is not (ScannedStyle.Plain or ScannedStyle.SingleQuoted or ScannedStyle.DoubleQuoted))
            return null;
        if (s.Path.Segment is not { Index: not null } || s.Path.Parent is not { } parent || !IsEnvList(parent))
            return null;
        var m = Entry.Match(value);
        if (!m.Success)
            return null;
        var name = m.Groups["name"].Value;
        var quoted = s.Style is not ScannedStyle.Plain;
        var contentStart = s.Start + (quoted ? 1 : 0);
        var valueEnd = quoted ? s.End - 1 : s.End;
        if (s.Start < 0 || s.End > text.Length || contentStart > valueEnd)
            return null;
        // The raw '=' maps (GLM r1 I10): the raw text up to the first raw '=' is the name exactly.
        var equals = text.IndexOf('=', contentStart, valueEnd - contentStart);
        if (equals < 0 || string.CompareOrdinal(text, contentStart, name, 0, name.Length) != 0 || equals - contentStart != name.Length)
            return null;
        var valueStart = equals + 1;
        var insertAt = s.Position switch
        {
            ScalarPosition.SequenceEntry => s.End,
            ScalarPosition.Flow => FlowInsertAt(text, s.End),
            _ => (int?)null,
        };
        var part = m.Groups["value"].Value;
        var split = s with
        {
            Path = parent.Append(new KeySegment(name, null)),
            Value = part,
            Empty = part.Length == 0,
            Position = insertAt is null ? s.Position : ScalarPosition.EnvEntry,
            Env = new EnvEntrySpan(valueStart, valueEnd, insertAt),
        };
        return (split, name);
    }

    /// <summary>The sequence holds env entries: its path ends in <c>environment</c>, or in <c>build</c> then <c>args</c>.</summary>
    private static bool IsEnvList(KeyPath sequence) =>
        sequence.Segment is { Text: "environment" }
        || (sequence.Segment is { Text: "args" } && sequence.Parent?.Segment is { Text: "build" });

    /// <summary>
    /// D3: in a flow sequence, where the marker goes when the entry is the last scalar on its line: from
    /// <paramref name="end"/> to a '#' or the line's end only spaces, tabs, ',', ']' and '}'; just after the last of
    /// those indicators, or <paramref name="end"/> when there is none. Null otherwise.
    /// </summary>
    private static int? FlowInsertAt(string text, int end)
    {
        var insertAt = end;
        for (var i = end; i < text.Length; i++)
        {
            var c = text[i];
            if (c is '#' or '\n' or '\r')
                break;
            if (c is ',' or ']' or '}')
                insertAt = i + 1;
            else if (c is not (' ' or '\t'))
                return null;
        }
        return insertAt;
    }

    /// <summary>
    /// D3 (GLM r2 I1): a converted split entry whose name holds a stored vault value or a value this run stores is left in
    /// place (<c>position</c>), as at cbcc4e2; called once after every step that can still make a judgement Converted.
    /// </summary>
    internal static void CheckNames(IEnumerable<global::TswapCore.Extract.ExtractScan.ScalarJudgement> judgements, IExtractVault vault)
    {
        var all = judgements.ToList();
        var planned = all.Where(j => j.Judgement.Stored)
            .Select(j => j.Scalar.IsKey ? j.Scalar.Value : ExtractScan.StoredValueOf(j.Scalar, j.Context!))
            .OfType<string>().Where(v => v.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        foreach (var j in all)
        {
            if (j.Scalar.IsKey || j.Scalar.Env is null || j.Judgement.Action is not ItemAction.Converted
                || j.Scalar.Path.Segment is not { Text: { } name })
                continue;
            var parts = name.Split(['_', '.', '-']);
            if (vault.ContainsStored(name)
                || planned.Any(v => parts.Contains(v, StringComparer.Ordinal) || (v.Length >= 4 && name.Contains(v, StringComparison.Ordinal))))
                j.Judgement = j.Judgement with { Action = ItemAction.LeftInPlace, Reason = ItemReasons.Position, CapabilityUrlCause = false };
        }
    }
}
