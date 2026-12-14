namespace TswapCore.Extract;

/// <summary>
/// Brief B5d (#557), decisions 2 to 5: resolves what <c>--convert</c> (or the prompt) names against the scan's ID map and
/// its read files, and converts it in the demotion's step, before any value is collected for redaction. Every error is a
/// <see cref="TswapException"/> naming a position, never the typed text, thrown before anything is written. Nothing here
/// prints or keeps a value.
/// </summary>
internal static class ExtractConversion
{
    /// <summary>
    /// What a request resolved to: each judgement once, in order; the attach reason each converted value gets at an
    /// applied attach entry (by scalar: <c>convert-option</c> for a suggestion, today's reason for any other).
    /// </summary>
    internal sealed record Resolved(List<ExtractScan.ScalarJudgement> Judgements, Dictionary<object, string> AttachReasons)
    {
        public override string ToString() => $"Resolved({Judgements.Count})";
    }

    /// <summary>One read file's judgements.</summary>
    internal sealed record FileScalars(InputEntry Entry, IReadOnlyList<ExtractScan.ScalarJudgement> Scalars)
    {
        public override string ToString() => $"FileScalars({Scalars.Count})";
    }

    /// <summary>
    /// Resolves <paramref name="request"/>: <c>all</c> is every ID of <paramref name="ids"/>; an ID the map doesn't hold is
    /// <see cref="ConvertRequest.UnknownId"/> (or, from the prompt, <see cref="ConvertRequest.ChangedWhileChoosing"/>); a
    /// full location names one value scalar of a read file (decision 3's refusals in order: a Compose list entry, a
    /// marker, a value extract never stores, one it can't store). <paramref name="attachScalars"/>: the scalars an applied
    /// attach entry names (decision 5).
    /// </summary>
    internal static Resolved Resolve(ConvertRequest request, IReadOnlyDictionary<object, string> ids, IReadOnlyList<FileScalars> files,
        IReadOnlySet<object> attachScalars)
    {
        var all = files.SelectMany(f => f.Scalars).Where(j => !j.MemberOnly).ToList();
        var byScalar = new Dictionary<object, ExtractScan.ScalarJudgement>(ReferenceEqualityComparer.Instance);
        foreach (var j in all)
            byScalar.TryAdd(j.Scalar, j);
        var byId = ids.ToDictionary(kv => kv.Value, kv => kv.Key, StringComparer.Ordinal);
        var chosen = new List<ExtractScan.ScalarJudgement>();
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var reasons = new Dictionary<object, string>(ReferenceEqualityComparer.Instance);
        void Add(ExtractScan.ScalarJudgement j)
        {
            if (!seen.Add(j))
                return;
            var judgement = j.Judgement;
            if (judgement.Action is ItemAction.Setting)
            {
                // Decision 5: --convert wins over an entry at a suggestion for this run.
                chosen.Add(j);
                reasons[j.Scalar] = SettingShapes.ConvertOption;
                return;
            }
            // A value stored already: nothing changes, and an entry's note (B5b's never-suggest warning first) is today's.
            if (judgement.Stored)
                return;
            if (attachScalars.Contains(j.Scalar))
            {
                // Decision 5: any other value under an entry is converted, and the entry's note stays as today's. A value
                // with no K hit, a row or no setting key is not-a-setting-key; a K hit with no row is converted or stored,
                // so nothing else reaches here.
                var words = KeyWords.LastKey(j.Scalar.Path) is { } last ? KeyWords.Words(last) : [];
                if (judgement.IsItem && judgement.Hits.HasFlag(RuleHits.K) && judgement.Row is TableRow.None && SettingShapes.IsSettingKey(words))
                    throw new InvalidOperationException("A value under an attach entry with no today's reason.");
                reasons[j.Scalar] = "not-a-setting-key";
            }
            chosen.Add(j);
        }
        if (request.All)
        {
            foreach (var scalar in ids.Keys)
                Add(byScalar[scalar]);
            return new Resolved(chosen, reasons);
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
            Add(AtLocation(target, files, ids));
        }
        return new Resolved(chosen, reasons);
    }

    /// <summary>Decision 3: the judgement of the value scalar a full location names, or a refusal.</summary>
    private static ExtractScan.ScalarJudgement AtLocation(ConvertTarget target, IReadOnlyList<FileScalars> files, IReadOnlyDictionary<object, string> ids)
    {
        var location = target.Location!;
        var hash = location.IndexOf('#');
        var path = location[..hash];
        var part = AttachEntry.ParseKeyPart(location[(hash + 1)..]) ?? throw new InvalidOperationException("A parsed location doesn't parse.");
        var position = target.Position;
        var file = files.FirstOrDefault(f => f.Entry.Read && string.Equals(f.Entry.RealPath, path, StringComparison.Ordinal))
            ?? throw new TswapException(ConvertRequest.NamesNothing(position));
        var raw = SettingShapes.ScalarAt(file.Entry, part);
        if (raw is null)
        {
            // A Compose list entry named by its split name (environment.NAME): the split judgement, never a raw scalar.
            var split = file.Scalars.FirstOrDefault(j => !j.MemberOnly && j.Scalar.Env is not null && j.Scalar.Document == part.Document
                && SettingShapes.SamePath(j.Scalar.Path, part) && j.Duplicate == part.Ordinal);
            if (split is not null)
                throw EnvEntry(position, split, ids);
            throw new TswapException(ConvertRequest.NamesNothing(position));
        }
        var j = file.Scalars.FirstOrDefault(j => !j.MemberOnly && ReferenceEquals(j.Scalar, raw))
            ?? file.Scalars.FirstOrDefault(j => !j.MemberOnly && j.Scalar.Env is not null && j.Scalar.Document == raw.Document
                && j.Scalar.Start == raw.Start && j.Scalar.End == raw.End)
            ?? throw new InvalidOperationException("A read value scalar without its judgement.");
        if (j.Scalar.Env is not null || (j.Context is { } context && EnvEntries.IsEntry(raw, context)))
            throw EnvEntry(position, j, ids);
        if (SettingShapes.HoldsMarker(file.Entry, raw))
            throw new TswapException(ConvertRequest.HoldsMarker(position));
        if (Exclusions.IsValueExclusion(raw))
            throw new TswapException(ConvertRequest.NeverStores(position));
        if (raw.Value is not { } value || value.Length > Validation.MaxIngestedLength)
            throw new TswapException(ConvertRequest.CantStore(position));
        return j;
    }

    private static TswapException EnvEntry(int position, ExtractScan.ScalarJudgement j, IReadOnlyDictionary<object, string> ids) =>
        new(ids.TryGetValue(j.Scalar, out var id)
            ? ConvertRequest.EnvEntryWithId(position, OutputRedaction.Generated(id).Text)
            : ConvertRequest.EnvEntryNoId(position));

    /// <summary>
    /// Decision 4: converts each resolved judgement: a suggestion gets its stored outcome back (as the demotion gives it);
    /// any other value is judged by <see cref="Detection.Chosen"/>. Returns whether any judgement changed.
    /// </summary>
    internal static bool Apply(Resolved resolved)
    {
        var changed = false;
        foreach (var j in resolved.Judgements)
        {
            j.Judgement = j.Judgement.Action is ItemAction.Setting
                ? j.Judgement.StoredOutcome!
                : Detection.Chosen(j.Scalar, j.Context!, j.Rules, j.Judgement);
            changed = true;
        }
        return changed;
    }
}
