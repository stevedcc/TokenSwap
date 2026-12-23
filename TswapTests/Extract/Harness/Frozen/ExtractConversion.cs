namespace TswapTests.Extract.Harness.Frozen;

using TswapCore;
using TswapCore.Extract;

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
    /// <param name="Named">
    /// Brief B5e (#557) item 2: the stored values named under an attach entry that keep today's outcome (the clause in
    /// <see cref="Resolve"/>); <see cref="NamedVerdicts"/> turns such an entry's would-attach into <c>convert-option</c>.
    /// </param>
    internal sealed record Resolved(List<global::TswapCore.Extract.ExtractScan.ScalarJudgement> Judgements, Dictionary<object, string> AttachReasons, HashSet<object> Named)
    {
        public override string ToString() => $"Resolved({Judgements.Count})";
    }

    /// <summary>One read file's judgements.</summary>
    internal sealed record FileScalars(InputEntry Entry, IReadOnlyList<global::TswapCore.Extract.ExtractScan.ScalarJudgement> Scalars)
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
        var byScalar = new Dictionary<object, global::TswapCore.Extract.ExtractScan.ScalarJudgement>(ReferenceEqualityComparer.Instance);
        foreach (var j in all)
            byScalar.TryAdd(j.Scalar, j);
        var byId = ids.ToDictionary(kv => kv.Value, kv => kv.Key, StringComparer.Ordinal);
        var chosen = new List<global::TswapCore.Extract.ExtractScan.ScalarJudgement>();
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var reasons = new Dictionary<object, string>(ReferenceEqualityComparer.Instance);
        var named = new HashSet<object>(ReferenceEqualityComparer.Instance);
        void Add(global::TswapCore.Extract.ExtractScan.ScalarJudgement j)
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
            var underEntry = attachScalars.Contains(j.Scalar);
            if (judgement.Stored)
            {
                // Round 1 (GLM I1, the owner's ruling): an explicit --convert wins over a value the run stores but leaves in
                // place (an excluded shape, as decision 4 says for key exclusions): it is converted where its position
                // takes a marker; where it can't, or where it is converted already, it keeps today's outcome. Decision 5
                // and brief B5e (#557) items 2 and 3: under an applied attach entry at a setting key (today's note
                // never-suggest, no-shape, no-target or value-changed, or would-attach) the value keeps today's outcome,
                // stored and left in place, and is never stored as a field: NamedVerdicts gives would-attach convert-option.
                // Brief B5g (#557), item 1: a pure repeat converted by its F hit alone is stored by the choice (Chosen, its
                // own hit), so a short or numeric one isn't held back.
                if (judgement.Action is ItemAction.Converted && !j.PureRepeat)
                    return;
                if (underEntry && !IsNotASettingKey(judgement, j.Scalar))
                {
                    named.Add(j.Scalar);
                    return;
                }
                if (Detection.Chosen(j.Scalar, j.Context!, j.Rules, judgement).Action is not ItemAction.Converted)
                    return;
            }
            else if (underEntry && !IsNotASettingKey(judgement, j.Scalar))
            {
                // A K hit with no row under a setting key is converted, stored or a suggestion, so nothing reaches here.
                throw new InvalidOperationException("A value under an attach entry with no today's reason.");
            }
            // Decision 5: any other value under an entry is converted, and the entry's note stays as today's.
            if (underEntry)
                reasons[j.Scalar] = "not-a-setting-key";
            chosen.Add(j);
        }
        if (request.All)
        {
            foreach (var scalar in ids.Keys)
                Add(byScalar[scalar]);
            return new Resolved(chosen, reasons, named);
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
        return new Resolved(chosen, reasons, named);
    }

    /// <summary>
    /// Brief B5e (#557) item 2: an applied entry's verdict at a value <c>--convert</c> named that keeps today's outcome
    /// (<see cref="Resolved.Named"/>), decided after today's verdict (and so after the run's redaction): would-attach
    /// becomes <c>convert-option</c>, every other note stays. A real run still checks the entry's MAC first, so a value
    /// that doesn't give it is <c>value-changed</c> as without <c>--convert</c>; neither attaches.
    /// </summary>
    internal static void NamedVerdicts(List<global::TswapCore.Extract.SettingShapes.AttachVerdict> verdicts, IReadOnlySet<object> named, IExtractVault vault, bool realRun)
    {
        for (var k = 0; k < verdicts.Count; k++)
        {
            var v = verdicts[k];
            if (v.Reason is not null || v.Scalar is not { } scalar || !named.Contains(scalar))
                continue;
            var item = v.Item ?? throw new InvalidOperationException("A would-attach verdict without its item.");
            verdicts[k] = v with { Reason = realRun && !vault.AttachMatches(v.Entry, item.Value!) ? "value-changed" : SettingShapes.ConvertOption };
        }
    }

    /// <summary>
    /// Decision 5 (round 1, GLM M4): whether an attach entry at a value with this judgement gives <c>not-a-setting-key</c>
    /// today, as <see cref="SettingShapes.LocationVerdict"/>'s first clause does for a non-suggestion: no item, no K hit,
    /// a row, or a last key that isn't a setting key.
    /// </summary>
    internal static bool IsNotASettingKey(Judgement judgement, ScannedScalar scalar)
    {
        var words = KeyWords.LastKey(scalar.Path) is { } last ? KeyWords.Words(last) : [];
        return !judgement.IsItem || !judgement.Hits.HasFlag(RuleHits.K) || judgement.Row is not TableRow.None || !SettingShapes.IsSettingKey(words);
    }

    /// <summary>Decision 3: the judgement of the value scalar a full location names, or a refusal.</summary>
    private static global::TswapCore.Extract.ExtractScan.ScalarJudgement AtLocation(ConvertTarget target, IReadOnlyList<FileScalars> files, IReadOnlyDictionary<object, string> ids)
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
        if (IsManifestHead(file.Entry.Result!, raw))
            throw new TswapException(ConvertRequest.ManifestHead(position));
        // Round 3 (the owner's placeholder rule of 2026-12-15): a placeholder the run doesn't store is refused as a value
        // exclusion is; one the run stores anyway (a Kubernetes Secret's value) keeps B5d's outcome.
        // Brief B5f (#557), item E: so is a whole template action the run doesn't store (storing it would break the template).
        if (Exclusions.IsValueExclusion(raw)
            || (raw.Value is { } text && (Exclusions.IsPlaceholder(text) || Exclusions.IsWholeAction(text)) && !j.Judgement.Stored))
            throw new TswapException(ConvertRequest.NeverStores(position));
        if (raw.Value is not { } value || value.Length > Validation.MaxIngestedLength)
            throw new TswapException(ConvertRequest.CantStore(position));
        return j;
    }

    /// <summary>
    /// Brief B6c (#580), item 3: a value scalar at depth 1 that is the <c>kind</c> of a document
    /// <see cref="Detection.SecretDocuments"/> reads as a Secret, or the <c>kind</c> or <c>apiVersion</c> of a document that
    /// has both keys at depth 1.
    /// </summary>
    private static bool IsManifestHead(ReadResult result, ScannedScalar raw)
    {
        if (raw.IsKey || raw.Path.Depth != 1 || raw.Path.Segment is not { Index: null, Text: "kind" or "apiVersion" } segment)
            return false;
        if (segment.Text == "kind" && Detection.SecretDocuments(result).Contains(raw.Document))
            return true;
        return HasTopKey(result, raw.Document, "kind") && HasTopKey(result, raw.Document, "apiVersion");
    }

    /// <summary>
    /// Document <paramref name="document"/>'s root mapping has <paramref name="key"/>: a scalar at or under it, or the key
    /// scalar itself (a root-level key scalar has the root path and the key's text as its value; the B6c final review: a key
    /// holding an empty sequence or mapping has no other scalar).
    /// </summary>
    private static bool HasTopKey(ReadResult result, int document, string key) =>
        result.Scalars.Any(s => s.Document == document
            && (s.IsKey && s.Path.Depth == 0 ? s.Value == key
                : s.Path.Depth >= 1 && s.Path.Segments()[0] is { Index: null } first && first.Text == key));

    /// <summary>
    /// Decision 3's refusal of a Compose list entry: its ID when it is a suggestion; round 1 (GLM M2): that this run stores
    /// it already when its judgement is stored; else that it has no ID.
    /// </summary>
    private static TswapException EnvEntry(int position, global::TswapCore.Extract.ExtractScan.ScalarJudgement j, IReadOnlyDictionary<object, string> ids) =>
        new(ids.TryGetValue(j.Scalar, out var id) ? ConvertRequest.EnvEntryWithId(position, OutputRedaction.Generated(id).Text)
            : j.Judgement.Stored ? ConvertRequest.EnvEntryStored(position)
            : ConvertRequest.EnvEntryNoId(position));

    /// <summary>
    /// Decision 4: converts each resolved judgement: a suggestion gets its stored outcome back (as the demotion gives it);
    /// any other value is judged as chosen (<see cref="Detection.Chosen"/>'s lookup). Brief B6b-3 (#580): both are a
    /// re-lookup with a run fact (<see cref="RunFacts.ChosenSuggestion"/>, <see cref="RunFacts.Chosen"/>). Returns whether
    /// any judgement changed.
    /// </summary>
    internal static bool Apply(Resolved resolved)
    {
        var changed = false;
        foreach (var j in resolved.Judgements)
        {
            Detection.Relook(j, j.Judgement.Action is ItemAction.Setting ? RunFacts.ChosenSuggestion : RunFacts.Chosen);
            // Brief B5g (#557), item 1 (the final review's ruling): a chosen value is secret-like for listing its repeats.
            j.ChosenByConvert = true;
            changed = true;
        }
        return changed;
    }
}
