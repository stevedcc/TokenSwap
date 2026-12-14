namespace TswapCore.Extract;

/// <summary>
/// Brief B5d (#557), decisions 2 to 4: resolves what <c>--convert</c> (or the prompt) names against the scan's ID map, and
/// converts it in the demotion's step, before any value is collected for redaction: a suggestion gets its stored outcome
/// back (as a demotion gives it). Every error is a <see cref="TswapException"/> naming a position, never the typed text,
/// thrown before anything is written. Nothing here prints or keeps a value.
/// </summary>
internal static class ExtractConversion
{
    /// <summary>What a request resolved to: each judgement once, and which of them were suggestions (by scalar).</summary>
    internal sealed record Resolved(List<ExtractScan.ScalarJudgement> Judgements, HashSet<object> Suggestions)
    {
        public override string ToString() => $"Resolved({Judgements.Count})";
    }

    /// <summary>
    /// Resolves <paramref name="request"/>: <c>all</c> is every ID of <paramref name="ids"/>; an ID the map doesn't hold is
    /// <see cref="ConvertRequest.UnknownId"/> (or, from the prompt, <see cref="ConvertRequest.ChangedWhileChoosing"/>).
    /// </summary>
    internal static Resolved Resolve(ConvertRequest request, IReadOnlyDictionary<object, string> ids, IReadOnlyList<ExtractScan.ScalarJudgement> all)
    {
        var byScalar = new Dictionary<object, ExtractScan.ScalarJudgement>(ReferenceEqualityComparer.Instance);
        foreach (var j in all.Where(j => !j.MemberOnly))
            byScalar.TryAdd(j.Scalar, j);
        var byId = ids.ToDictionary(kv => kv.Value, kv => kv.Key, StringComparer.Ordinal);
        var chosen = new List<ExtractScan.ScalarJudgement>();
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var suggestions = new HashSet<object>(ReferenceEqualityComparer.Instance);
        void Add(ExtractScan.ScalarJudgement j)
        {
            if (!seen.Add(j))
                return;
            chosen.Add(j);
            if (j.Judgement.Action is ItemAction.Setting)
                suggestions.Add(j.Scalar);
        }
        if (request.All)
        {
            foreach (var scalar in ids.Keys)
                Add(byScalar[scalar]);
            return new Resolved(chosen, suggestions);
        }
        foreach (var target in request.Targets)
        {
            if (target.Id is { } id)
            {
                if (!byId.TryGetValue(id, out var scalar))
                    throw new TswapException(request.FromPrompt ? ConvertRequest.ChangedWhileChoosing : ConvertRequest.UnknownId(target.Position));
                Add(byScalar[scalar]);
                continue;
            }
            throw new InvalidOperationException("A full location isn't resolved yet.");
        }
        return new Resolved(chosen, suggestions);
    }

    /// <summary>
    /// Decision 4: converts each resolved judgement: a suggestion gets its stored outcome back (as the demotion gives it).
    /// Returns whether any judgement changed.
    /// </summary>
    internal static bool Apply(Resolved resolved)
    {
        var changed = false;
        foreach (var j in resolved.Judgements)
        {
            if (j.Judgement.Action is ItemAction.Setting)
            {
                j.Judgement = j.Judgement.StoredOutcome!;
                changed = true;
            }
        }
        return changed;
    }
}
