using System.Runtime.CompilerServices;
using System.Text;

namespace TswapCore.Extract;

/// <summary>What a scan is asked to do.</summary>
public sealed record ExtractRequest(IReadOnlyList<string> Paths, string CurrentDirectory, string? Prefix, IExtractFileFacts Facts,
    Action<string> Warn)
{
    /// <summary>The YAML reader seam (null: T72's reader).</summary>
    public Func<string, ReadResult>? Yaml { get; init; }

    /// <summary>The JSON reader seam (null: T72's reader).</summary>
    public Func<byte[], ReadResult>? Json { get; init; }

    /// <summary>Brief B3a (#171), D2: the vault the scan dedupes and names against (the command always passes the real one).</summary>
    public IExtractVault Vault { get; init; } = ExtractVault.Empty;

    /// <summary>Brief B3a (#171), D1: a real run (not <c>--dry-run</c>).</summary>
    public bool RealRun { get; init; }

    /// <summary>Brief B3a (#171), D6: who makes the field changes (the command's <c>FieldWhoSource.Current(ctx, "extract")</c>).</summary>
    public Fields.FieldWho Who { get; init; } = new("", null, false, false, "extract");

    /// <summary>
    /// Brief B3b (#171), D5: who writes an attachment of the entry with this id (the command's
    /// <c>FieldWhoSource.Current(ctx, "extract:" + id)</c>); it may throw a <see cref="TswapException"/> for a refused label.
    /// </summary>
    public Func<string, Fields.FieldWho> AttachWho { get; init; } = id => new("", null, false, false, "extract:" + id);

    /// <summary>Brief B5d (#557), decisions 2 and 6: what <c>--convert</c> or the prompt names (null: nothing).</summary>
    public ConvertRequest? Convert { get; init; }

    /// <summary>
    /// Brief B5g (#557), item 0: <c>-v</c>: explain each item (<see cref="ExtractItem.Why"/>) and list the silenced values
    /// (<see cref="ExtractScanResult.Silenced"/>). Off: neither is made, so nothing more is rendered.
    /// </summary>
    public bool Explain { get; init; }

    public override string ToString() => $"ExtractRequest({Paths.Count} paths)";
}

/// <summary>An input of the report: its entry, rendered display path and D11's status.</summary>
public sealed record ScannedFile(InputEntry Entry, RedactedText DisplayPath, string Status)
{
    /// <summary>Brief B3a (#171), D10/D11: why a planned file was not rewritten (<c>changed</c> or <c>write-failed</c>).</summary>
    public string? WriteReason { get; init; }

    public bool Read => Entry.Read;

    public override string ToString() => $"ScannedFile({Status})";
}

/// <summary>What kind of scalar an item is.</summary>
public enum ItemSource { Value, Key, Comment }

/// <summary>
/// One item of the report (D6, D7, D11). <see cref="Value"/> is the decoded value (B3 stores it; never printed).
/// <see cref="ToString"/> prints positions and kinds only.
/// </summary>
public sealed record ExtractItem(ScannedFile File, ItemSource Source, int Line, int Column, KeyPath Path, RedactedText KeyPathText,
    int Document, int Duplicate, Judgement Judgement)
{
    /// <summary>The decoded value (a key's text for a key item); null for a comment or an undecodable value.</summary>
    public string? Value { get; init; }

    /// <summary>The scalar (null for a comment).</summary>
    public ScannedScalar? Scalar { get; init; }

    /// <summary>The stored item's name.</summary>
    public RedactedText? Name { get; internal set; }

    /// <summary><c>new</c>, <c>run</c>, <c>vault</c> or <c>previous</c> for a stored item (B3a D3).</summary>
    public string? Reused { get; internal set; }

    /// <summary>Brief B3a (#171), D3: the stored item's value is its secret's previous value (its marker is <c>NAME:previous</c>).</summary>
    public bool Previous { get; internal set; }

    /// <summary>Brief B3a (#171), D3: the vault secret it reuses is burned.</summary>
    public bool Burned { get; internal set; }

    /// <summary>Brief B3a (#171), D3: the secret a merge set this value aside on (a set-aside item), rendered.</summary>
    public RedactedText? SetAsideOn { get; internal set; }

    /// <summary>Brief B3a (#171): the secret's name as the vault and the plan hold it (never printed; <see cref="Name"/> is printed).</summary>
    public string? SecretName { get; internal set; }

    /// <summary>Brief B3a (#171), D5: the value stored for this item (the decoded <c>data:</c> value or the scalar's); never printed.</summary>
    internal string? StoredValue { get; set; }

    /// <summary>Brief B3a (#171), D7.1: left in place because its file, written back with markers, would be over 4 MiB.</summary>
    public bool TooLong { get; init; }

    /// <summary>Brief B3a (#171), D5: <see cref="StoredValue"/> is a <c>data:</c> value's decoding (its advice says so).</summary>
    public bool Decoded { get; internal set; }

    /// <summary>
    /// The advice's <c>&lt;k&gt;</c>, rendered for the file's format (YAML as written or double-quoted, JSON a JSON string),
    /// or null for the move-it-out advice.
    /// </summary>
    public RedactedText? AdviceKey { get; internal set; }

    /// <summary>
    /// Brief B5g (#557), item 1: a short or numeric pure repeat, listed as an <c>elsewhere</c> item in place of being
    /// converted (<see cref="ExtractScan"/>'s naming loop).
    /// </summary>
    public bool HeldRepeat { get; internal set; }

    /// <summary>
    /// Brief B5g (#557), item 1 (the final review's ruling): stored because <c>--convert</c> chose it (a suggestion or not;
    /// by <c>all</c>, an ID or a location), so its value is secret-like for listing its repeats (<see cref="ElsewhereScan"/>).
    /// </summary>
    public bool ChosenByConvert { get; internal set; }

    /// <summary>Brief B5g (#557), item 0: why it is an item (<c>tswap -v extract</c>); set once the items are final.</summary>
    public Explanation? Why { get; internal set; }

    public ItemAction Action => Judgement.Action;

    public string? Reason => Judgement.Reason;

    public bool Stored => (Source is ItemSource.Key && Judgement.Reason != ItemReasons.NotStorable) || Judgement.Stored;

    /// <summary>
    /// Brief B3b (#171), D3: what the naming loop gave a tentatively attached item (its judgement, name, secret name and
    /// reuse), for D5.6's revert; null for every other item.
    /// </summary>
    internal ProvisionalItem? ProvisionalName { get; init; }

    public override string ToString() => $"ExtractItem({Source}, line {Line} column {Column}, {Judgement})";
}

/// <summary>Brief B3b (#171), D3: an item's naming before it was attached tentatively. ToString prints no name.</summary>
internal sealed record ProvisionalItem(Judgement Judgement, RedactedText? Name, string? SecretName, string? Reused)
{
    public override string ToString() => $"ProvisionalItem({Judgement})";
}

/// <summary>An <c>attach-refused</c> note (D10; Task 7).</summary>
public sealed record ExtractNote(ScannedFile File, int? Line, RedactedText KeyPathText, int Document, int Duplicate, string Reason,
    RedactedText? Location)
{
    /// <summary>Brief B3a (#171): the note's code (<c>attach-refused</c>, or D6's <c>consumers-skipped</c>).</summary>
    public string Code { get; init; } = "attach-refused";

    /// <summary>Brief B3a (#171), D6: the record a <c>consumers-skipped</c> note names; from B3b also a field note's target.</summary>
    public RedactedText? Name { get; init; }

    /// <summary>Brief B3b (#171), D5.8: a field note's field name (rendered).</summary>
    public RedactedText? Field { get; init; }

    /// <summary>Brief B3b (#171), D5.8: a <c>field-kept</c> note's existing label (rendered), or null for none.</summary>
    public RedactedText? Label { get; init; }

    public override string ToString() => $"ExtractNote({Reason})";
}

/// <summary>A possible setting (D10; Task 7).</summary>
public sealed record ExtractSuggestion(ExtractItem Item, string Shape, RedactedText LocationKey, string? Rule, RedactedText? RuleEntry,
    string? RuleNote)
{
    /// <summary>Brief B5b (#557), item 1: the first target's name (the secret beside the setting), or null for none.</summary>
    public RedactedText? TargetName { get; init; }

    /// <summary>Brief B5d (#557), decision 1: the suggestion's ID (<c>s-</c> and hex), from the scan's one ID map.</summary>
    public string Id { get; init; } = "";

    public override string ToString() => $"ExtractSuggestion({Shape})";
}

/// <summary>A <c>would-attach</c> item (D10): the setting, its target (an item, or null for a marker) and the field.</summary>
public sealed record WouldAttach(ExtractItem Setting, ExtractItem? Target, RedactedText TargetName, RedactedText Field)
{
    public override string ToString() => "WouldAttach";
}

/// <summary>Everything a dry run found: what B3 consumes.</summary>
public sealed record ExtractScanResult(OperatorRules OperatorRules, DetectionRules Rules, IReadOnlyList<ScannedFile> Files,
    IReadOnlyList<ExtractItem> Items, IReadOnlyList<ExtractNote> Notes, IReadOnlyList<ExtractSuggestion> Suggestions,
    IReadOnlyList<WouldAttach> WouldAttach, int OtherFilesNotRead, bool GitWorkTree, OutputRedaction Redaction)
{
    /// <summary>Brief B3a (#171), D6/D7: the records this run writes.</summary>
    public IReadOnlyList<PlannedRecord> Records { get; init; } = [];

    /// <summary>Brief B3a (#171), D7: the rewrite of each file with a converted item.</summary>
    public IReadOnlyList<PlannedRewrite> Rewrites { get; init; } = [];

    /// <summary>Brief B3a (#171), D7/D8: this run's planned values' index (the caller disposes it after staging).</summary>
    public PlannedIndex? Planned { get; init; }

    /// <summary>Brief B3b (#171), D5: a real run's surviving attachments (empty in a dry run).</summary>
    public IReadOnlyList<AttachedSetting> Attached { get; init; } = [];

    /// <summary>Brief B5g (#557), item 0: the values a rule hit that ended with no item, in report order.</summary>
    public IReadOnlyList<SilencedValue> Silenced { get; init; } = [];

    public override string ToString() => $"ExtractScanResult({Files.Count} files, {Items.Count} items)";
}

/// <summary>
/// Brief T72b (#171): the dry run's scan, which B3 consumes. Loads the operator file (D8, D9), finds and reads the inputs
/// (D2), loads each work tree's repository file at its first file, judges every scalar, key and comment (D3-D6), builds
/// the run's output rule (D7), and names the stored items. Writes nothing; nothing here prints.
/// </summary>
public static class ExtractScan
{
    /// <summary>Brief B3b (#171), D1: test seam, invoked with the run's vault right after it is assigned.</summary>
    internal static Action<IExtractVault>? VaultForTests;

    /// <summary>
    /// Brief B6a (#580): test seam, invoked once per scan with every read file's final judgements (after the F pass, the
    /// demotion, <c>--convert</c> and the env-name check): the decision path's per-location outcome, which the result's
    /// items alone don't carry for a silent scalar, an embedded block's members or a comment's match spans. Changes nothing.
    /// </summary>
    internal static Action<IReadOnlyList<JudgedFile>>? JudgedForTests;

    /// <summary>Brief B6a (#580): one read file's final judgements, as <see cref="JudgedForTests"/> hands them.</summary>
    internal sealed record JudgedFile(InputEntry Entry, IReadOnlyList<ScalarJudgement> Scalars,
        IReadOnlyList<(ScannedComment Comment, CommentJudgement Judged)> Comments)
    {
        public override string ToString() => $"JudgedFile({Scalars.Count} scalars, {Comments.Count} comments)";
    }

    public static ExtractScanResult Run(ExtractRequest request)
    {
        // D2 (GLM r2 M9): a real run's exit 0 depends on the vault being wired.
        if (request.RealRun && ReferenceEquals(request.Vault, ExtractVault.Empty))
            throw new InvalidOperationException("A real run needs the vault.");
        var vault = request.Vault;
        VaultForTests?.Invoke(vault);
        var operatorRules = DetectionRulesFile.LoadOperator(request.Warn);
        if (operatorRules.Invalid is { } invalid)
            throw new TswapException(invalid);
        var rules = DetectionRules.BuiltIn;
        if (operatorRules.Status is OperatorRulesStatus.Applied)
        {
            var c = operatorRules.Content;
            rules = new DetectionRules
            {
                KeyWords = new HashSet<string>(c.KeyWords, StringComparer.Ordinal),
                ValuePrefixes = c.ValuePrefixes,
                ExcludeKeys = new HashSet<string>(c.ExcludeKeys, StringComparer.Ordinal),
                ExcludePaths = c.ExcludePaths,
            };
        }
        var inputs = new ExtractInputs(request.Facts, request.Yaml, request.Json);
        var resolved = inputs.Resolve(request.Paths, request.CurrentDirectory);
        var collected = inputs.Collect(resolved, request.CurrentDirectory, rules.ExcludePaths);

        var repositoryWords = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        var judged = new List<FileJudgement>();
        foreach (var entry in collected.Entries)
        {
            if (!entry.Read)
                continue;
            var fileRules = rules;
            if (entry.WorkTreeRoot is { } root)
            {
                if (!repositoryWords.TryGetValue(root, out var words))
                    repositoryWords[root] = words = DetectionRulesFile.LoadRepository(root, request.Warn);
                if (words.Count > 0)
                    fileRules = rules.WithKeyWords(words);
            }
            judged.Add(JudgeFile(entry, fileRules));
        }
        // D4: the run-wide F pass, after every file's first judgement.
        RuleF(judged, vault);
        DemoteSettings(judged, vault);
        // Brief B5d (#557), decision 1: the ID map, once, after the demotion and before any conversion or attach.
        var ids = SuggestionIds.Build([.. judged.SelectMany(f => f.Scalars.Where(j => j.Judgement.Action is ItemAction.Setting)
            .Select(j => ((object)j.Scalar, new SuggestionIds.Location(f.Entry.RealPath ?? f.Entry.FullPath, j.Scalar.Path, j.Scalar.Document,
                j.Duplicate))))]);
        // Brief B5d (#557), decision 4: the conversion, in the demotion's step (before any value is collected), then the
        // demotion again over the result; B5c's env-name check after both.
        IReadOnlyDictionary<object, string> attachReasons = new Dictionary<object, string>();
        IReadOnlySet<object> named = new HashSet<object>();
        if (request.Convert is { } convert)
        {
            var chosen = ExtractConversion.Resolve(convert, ids, [.. judged.Select(f => new ExtractConversion.FileScalars(f.Entry, f.Scalars))],
                AttachScalars(operatorRules, collected.Entries));
            attachReasons = chosen.AttachReasons;
            named = chosen.Named;
            if (ExtractConversion.Apply(chosen))
                DemoteSettings(judged, vault);
        }
        CheckEnvNames(judged.SelectMany(f => f.Scalars), vault);
        JudgedForTests?.Invoke([.. judged.Select(f => new JudgedFile(f.Entry, f.Scalars, f.Comments))]);

        var s = new List<string>();
        var n = new List<string>();
        var shortS = new List<string>();
        var shortInner = new List<string>();
        var quiet = new List<string>();
        var raw = new List<RawItem>();
        foreach (var file in judged)
            Collect(file, s, shortS, shortInner, n, quiet, raw);

        var redaction = new OutputRedaction(s, n, ReferenceEquals(vault, ExtractVault.Empty) ? null : vault.ContainsStored, quiet, shortS, shortInner);
        var items = new List<ExtractItem>();
        var names = new Dictionary<string, Named>(StringComparer.Ordinal);
        var taken = new HashSet<string>(vault.LiveNames, StringComparer.Ordinal);
        var byEntry = new Dictionary<InputEntry, ScannedFile>();
        foreach (var entry in collected.Entries)
            byEntry[entry] = new ScannedFile(entry, OutputRedaction.Path(entry.DisplayPath), "not-read");
        // Brief B5g (#557), item 1: a short or numeric pure repeat is named after every other item (whichever occurrence
        // comes first), then listed as an elsewhere item under the name its value got (this run's, or the vault's).
        var held = new List<RawItem>();
        foreach (var r in raw)
        {
            if (IsHeldRepeat(r))
                held.Add(r);
            else
                NameItem(r);
        }
        foreach (var r in held)
        {
            var value = r.StoredValue!;
            var heldName = names.TryGetValue(value, out var reused) ? reused
                : vault.Find(value) is { Kind: VaultMatchKind.Current or VaultMatchKind.Previous } match
                    ? new Named(redaction.VaultName(vault.Matcher.RedactName(match.Name)), match.Name, match.Kind is VaultMatchKind.Previous, match.Burned)
                    : null;
            if (heldName is null)
            {
                // Fail-closed: a value without a name here (its only stored occurrence was set aside) keeps today's outcome.
                NameItem(r);
                continue;
            }
            var judgement = r.Judgement with
            {
                Cell = TableCell.ExcludedShape, Action = ItemAction.LeftInPlace, Reason = ItemReasons.Elsewhere, CapabilityUrlCause = false,
            };
            items.Add(new ExtractItem(byEntry[r.Entry], r.Source, r.Line, r.Column, r.Path, redaction.KeyPath(r.Path), r.Document, r.Duplicate, judgement)
            {
                Value = r.Value, Scalar = r.Scalar, Name = heldName.Name, SecretName = heldName.SecretName, HeldRepeat = true,
            });
        }
        void NameItem(RawItem r)
        {
            var judgement = r.Judgement;
            var stored = r.Source is ItemSource.Key || judgement.Stored;
            VaultMatch? match = null;
            // D3.2: a value a merge set aside is left in place, not stored (as tocomment), unless this run stores it already.
            if (stored && r.StoredValue is { } candidate && !names.ContainsKey(candidate) && vault.Find(candidate) is { } found)
            {
                match = found;
                if (found.Kind is VaultMatchKind.SetAside)
                    judgement = judgement with { Action = ItemAction.LeftInPlace, Reason = ItemReasons.NotStorable, CapabilityUrlCause = false };
            }
            var item = new ExtractItem(byEntry[r.Entry], r.Source, r.Line, r.Column, r.Path,
                r.Source is ItemSource.Comment ? OutputRedaction.Generated("(comment)") : redaction.KeyPath(r.Path, keyItem: r.Source is ItemSource.Key),
                r.Document, r.Duplicate, judgement)
            {
                Value = r.Value, Scalar = r.Scalar, StoredValue = r.StoredValue, Decoded = r.Decoded, ChosenByConvert = r.ChosenByConvert,
            };
            if (match is { Kind: VaultMatchKind.SetAside })
            {
                item.SetAsideOn = redaction.VaultName(vault.Matcher.RedactName(match.Name));
            }
            else if (item.Stored && r.StoredValue is { } value)
            {
                if (names.TryGetValue(value, out var reused))
                {
                    (item.Name, item.SecretName, item.Previous, item.Burned) = (reused.Name, reused.SecretName, reused.Previous, reused.Burned);
                    item.Reused = "run";
                }
                else if (match is { Kind: VaultMatchKind.Current or VaultMatchKind.Previous })
                {
                    // D3.2: the vault's name (printed through the vault matcher's RedactName, D11).
                    var previous = match.Kind is VaultMatchKind.Previous;
                    var name = redaction.VaultName(vault.Matcher.RedactName(match.Name));
                    names[value] = new Named(name, match.Name, previous, match.Burned);
                    (item.Name, item.SecretName, item.Previous, item.Burned) = (name, match.Name, previous, match.Burned);
                    item.Reused = previous ? "previous" : "vault";
                }
                else
                {
                    var prefix = ExtractNaming.Part(ExtractNaming.PrefixSource(request.Prefix, r.Entry.RealPath ?? r.Entry.FullPath));
                    var keyParts = r.Source is ItemSource.Key
                        ? redaction.NameParts(r.Path.Append(new KeySegment(null, null, Undecodable: true)))
                        : redaction.NameParts(r.Path, r.Scalar?.PairName);
                    RedactedText name;
                    var collision = 1;
                    // D3.3: the collision check starts with the vault's live names.
                    do
                        name = ExtractNaming.Name(prefix, r.Document, keyParts, collision++, redaction);
                    while (!taken.Add(Plain(name)));
                    names[value] = new Named(name, Plain(name), false, false);
                    (item.Name, item.SecretName) = (name, Plain(name));
                    item.Reused = "new";
                }
                item.AdviceKey = Advice(redaction, r);
            }
            items.Add(item);
        }
        // B3b D2: the attach verdicts, once, before the plan, in both runs (byEntry's files, in the inputs' order).
        // Brief B5d (#557), decision 5: an attach entry at a converted value gives the reason the conversion fixed.
        var verdicts = SettingShapes.Verdicts(items, [.. collected.Entries.Select(e => byEntry[e])], operatorRules, redaction, vault, attachReasons).ToList();
        // Brief B5e (#557) item 2: a value --convert named is never stored as a field, its note decided on today's verdict.
        ExtractConversion.NamedVerdicts(verdicts, named, vault, request.RealRun);
        // B3b D3: a real run attaches each suggested location tentatively when its value gives the entry's MAC.
        if (request.RealRun)
            AttachTentatively(items, verdicts, vault);
        // D6: the fields, over this run's planned values fingerprinted in process (D8 uses the same index).
        PlannedIndex? planned = null;
        try
        {
            planned = Planned(items);
            var fields = ExtractFields.Plan(items, vault, request.Who, planned);
            var attach = new AttachFields.Result([], [], []);
            if (request.RealRun)
            {
                // B3b D5.6: the settle, owned here; a revert re-plans the values and fields once.
                attach = AttachFields.Plan(items, verdicts, fields.Records, vault, planned, request.Who, request.AttachWho, redaction, secondPass: false);
                if (attach.Reverted.Count > 0)
                {
                    // The first pass's notes of the items it reverted say why (the second pass no longer sees them as attached).
                    var reverted = attach.Reverted;
                    var whyReverted = attach.Notes.Where(n => reverted.Any(r => r.File.Entry == n.File.Entry && r.Line == n.Line
                        && r.Document == n.Document && r.Duplicate == n.Duplicate)).ToList();
                    var first = planned;
                    planned = null;
                    first.Dispose();
                    planned = Planned(items);
                    fields = ExtractFields.Plan(items, vault, request.Who, planned);
                    attach = AttachFields.Plan(items, verdicts, fields.Records, vault, planned, request.Who, request.AttachWho, redaction, secondPass: true);
                    if (attach.Reverted.Count > 0)
                        throw new InvalidOperationException("A second attach pass dropped an attachment.");
                    attach.Notes.InsertRange(0, whyReverted);
                }
            }
            // D7: the plan, its trial fill and D9's verification.
            var rewrites = ExtractPlan.Build(items, fields.Records, vault);
            // D8: a stored or planned value elsewhere in a YAML file; then the items in report order (file, line, column).
            ElsewhereScan.Run(items, collected.Entries, byEntry, vault, planned, redaction);
            // Brief B5c D3 (GLM r1 I7): an elsewhere item on a split env entry replaces its suspicious value item.
            var elsewhereSpans = items.Where(i => i.Reason is ItemReasons.Elsewhere && i.Scalar is not null)
                .Select(i => (i.File.Entry, i.Scalar!.Start, i.Scalar.End)).ToHashSet();
            items.RemoveAll(i => i.Action is ItemAction.Suspicious && i.Source is ItemSource.Value && i.Scalar?.Env is not null
                && elsewhereSpans.Contains((i.File.Entry, i.Scalar.Start, i.Scalar.End)));
            // B3b D5.10: an elsewhere item on an attached scalar withdraws that attachment; the elsewhere item stays.
            var elsewhere = items.Where(i => i.Reason is ItemReasons.Elsewhere && i.Scalar is not null)
                .Select(i => (object)i.Scalar!).ToHashSet(ReferenceEqualityComparer.Instance);
            var withdrawn = items.Where(i => i.Action is ItemAction.Attached && elsewhere.Contains(i.Scalar!))
                .ToHashSet(ReferenceEqualityComparer.Instance as IEqualityComparer<ExtractItem>);
            if (withdrawn.Count > 0)
            {
                items.RemoveAll(withdrawn.Contains);
                AttachFields.Withdraw(withdrawn, fields.Records, attach.Attached);
            }
            // Brief B5g (#557), item 0: each final item's explanation (copied along with every re-pointing below).
            var judgements = judged.SelectMany(f => f.Scalars.Where(j => !j.MemberOnly).Select(j => (f.Entry, j)))
                .GroupBy(x => (object)x.j.Scalar, ReferenceEqualityComparer.Instance)
                .ToDictionary(g => g.Key, g => g.First(), ReferenceEqualityComparer.Instance);
            foreach (var item in request.Explain ? items : [])
                item.Why = Explain(item, item.Scalar is { } sc && judgements.TryGetValue(sc, out var jj) ? jj.j : null, byEntry, redaction, vault);
            var fileOrder = collected.Entries.Select((e, i) => (e, i)).ToDictionary(x => x.e, x => x.i);
            items = [.. items.Select((item, index) => (item, index)).OrderBy(x => fileOrder[x.item.File.Entry]).ThenBy(x => x.item.Line)
                .ThenBy(x => x.item.Column).ThenBy(x => x.index).Select(x => x.item)];
            var files = new List<ScannedFile>();
            foreach (var entry in collected.Entries)
            {
                var converted = items.Any(i => i.File.Entry == entry && i.Action is ItemAction.Converted);
                var file = byEntry[entry] with { Status = !entry.Read ? "not-read" : converted ? "converted" : "unchanged" };
                files.Add(file);
                byEntry[entry] = file;
            }
            items = [.. items.Select(i => i with { File = byEntry[i.File.Entry] })];
            var silenced = request.Explain ? Silenced(judged, items, byEntry, redaction, vault) : [];
            var byScalar = items.Where(i => i.Scalar is not null && ExtractPlan.IsCandidate(i)).ToDictionary(i => (object)i.Scalar!, ReferenceEqualityComparer.Instance);
            rewrites = [.. rewrites.Select(r => r with
            {
                File = byEntry[r.File.Entry],
                Items = [.. r.Items.Select(i => (ExtractItem)byScalar[i.Scalar!])],
            })];
            // In report order: files as listed, then by line (B3b D5.11: the field notes are among them).
            var entryOrder = collected.Entries.Select((e, i) => (e, i)).ToDictionary(x => x.e, x => x.i);
            var notes = fields.Notes.Concat(attach.Notes).OrderBy(n => entryOrder[n.File.Entry]).ThenBy(n => n.Line)
                .Select(n => n with { File = byEntry[n.File.Entry] }).ToList();
            var git = items.Any(i => i.Stored && i.File.Entry.WorkTreeRoot is not null);
            // B3b D5.11: the verdicts and the attachments re-pointed to the final items and files.
            var final = Finals(items);
            var repointed = RePoint(verdicts, final, byEntry);
            var attached = attach.Attached.Select(a => a with { Setting = final(a.Setting)! }).ToList();
            var settings = SettingShapes.Run(items, redaction, operatorRules, DetectionRulesFile.Current.Platform, files, vault, repointed,
                request.RealRun);
            // Brief B5d (#557), decision 1: each suggestion's ID from the map (every suggestion was a setting when it was made).
            var suggestions = settings.Suggestions.Select(x => x with
            {
                Id = x.Item.Scalar is { } scalar && ids.TryGetValue(scalar, out var id) ? id
                    : throw new InvalidOperationException("A suggestion without an ID."),
            }).ToList();
            return new ExtractScanResult(operatorRules, rules, files, items, [.. settings.Notes, .. notes], suggestions,
                settings.WouldAttach, collected.OtherFilesNotRead, git, redaction)
                { Records = fields.Records, Planned = planned, Rewrites = rewrites, Attached = attached, Silenced = silenced };
        }
        catch
        {
            // B3b D5.6 (GLM r3 minor 3): no exception leaves a planned key unzeroed; on success the caller disposes it.
            planned?.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Brief B5g (#557), item 0: an item's explanation, from its judgement (a setting's stored outcome; an attached item's
    /// judgement before it was attached keeps the same hits) and its scalar's judgement (rules, F references). Key words
    /// and exclusion words go through the key-path redaction, the F pass's path is the file's display path, and a vault
    /// name is rendered as an item's name is (the vault matcher's RedactName, then D7).
    /// </summary>
    private static Explanation Explain(ExtractItem item, ScalarJudgement? j, IReadOnlyDictionary<InputEntry, ScannedFile> files,
        OutputRedaction redaction, IExtractVault vault) =>
        // Brief B6b-3 (#580), item 2: and what decided (the value scalar looked up again with its run facts).
        Deciders.Named(item, ExplainRules(item, j, files, redaction, vault),
            item.Source is not ItemSource.Comment && j is { MemberOnly: false, Scalar.IsKey: false, Context: not null } ? Relookup(j) : null);

    /// <summary>
    /// Brief B6b-3 (#580), item 2: a value scalar's decision, looked up again with the run facts its passes added (pure: it
    /// records nothing), its F hit kept.
    /// </summary>
    private static ScalarDecision Relookup(ScalarJudgement j) =>
        Detection.Decide(j.Scalar, j.Context!, j.Rules, j.Judgement.Hits.HasFlag(RuleHits.F), RunFactsOf(j));

    /// <summary>Brief B5g (#557), item 0: <see cref="Explain"/>'s rules, before the rows.</summary>
    private static Explanation ExplainRules(ExtractItem item, ScalarJudgement? j, IReadOnlyDictionary<InputEntry, ScannedFile> files,
        OutputRedaction redaction, IExtractVault vault)
    {
        if (item.Source is ItemSource.Comment)
            return new Explanation(RuleHits.None, [], TableRow.None) { Basis = item.Reason is ItemReasons.Elsewhere ? Explanation.Bases.Elsewhere : Explanation.Bases.Comment };
        // The final review's fix 2: an attached item is explained by the setting it was (its judgement before attaching).
        var before = item.Action is ItemAction.Attached && item.ProvisionalName is { } provisional ? provisional.Judgement : item.Judgement;
        var judgement = before.Action is ItemAction.Setting && before.StoredOutcome is { } outcome ? outcome : before;
        if (item.Reason is ItemReasons.Elsewhere && (judgement.Hits & RuleHits.F) == 0)
            return new Explanation(RuleHits.None, [], TableRow.None) { Basis = Explanation.Bases.Elsewhere };
        if (item.Reason == EmbeddedConfig.Reason)
            return new Explanation(RuleHits.None, [], TableRow.None) { Basis = Explanation.Bases.EmbeddedConfig };
        if (judgement.Hits is RuleHits.None && item.Action is ItemAction.Suspicious)
            return new Explanation(RuleHits.None, [], TableRow.None) { Basis = Explanation.Bases.Undecodable };
        var why = Describe(item.Scalar, judgement, j, files, redaction, vault);
        return before.Action is ItemAction.Setting ? why with { Basis = Explanation.Bases.Setting }
            : item.HeldRepeat ? why with { Basis = Explanation.Bases.ShortRepeat }
            : why;
    }

    /// <summary>Brief B5g (#557), item 0: a judgement's hits, key words, row and F references, rendered.</summary>
    private static Explanation Describe(ScannedScalar? scalar, Judgement judgement, ScalarJudgement? j,
        IReadOnlyDictionary<InputEntry, ScannedFile> files, OutputRedaction redaction, IExtractVault vault)
    {
        var hits = judgement.Hits;
        var rules = j?.Rules ?? DetectionRules.BuiltIn;
        var lastKey = scalar is null ? null : KeyWords.LastKey(scalar.Path);
        var lastKeyWords = lastKey is null ? [] : KeyWords.Words(lastKey);
        var keyWords = new List<string>();
        if ((hits.HasFlag(RuleHits.K) || judgement.Silencer is not null) && scalar is not null && !scalar.IsKey)
        {
            keyWords.AddRange(KeyWords.Matched(lastKeyWords, rules.KeyWords));
            if (scalar.PairName is { } pair)
                keyWords.AddRange(KeyWords.Matched(KeyWords.Words(pair), rules.KeyWords));
        }
        if (judgement.Silencer is not null)
            hits |= RuleHits.K;
        var why = new Explanation(hits, [.. keyWords.Distinct(StringComparer.Ordinal).Select(redaction.KeyWord)], judgement.Row)
        {
            Silencer = judgement.Silencer,
        };
        if (judgement.Row is TableRow.OperatorExclusion && Exclusions.OperatorExclusionWord(lastKeyWords, rules.ExcludeKeys) is { } op)
            why = why with { ExclusionWord = redaction.KeyWord(op) };
        if (judgement.Row is TableRow.BuiltInExclusion && Exclusions.BuiltInExclusionWord(lastKeyWords) is { } builtIn)
            why = why with { ExclusionWord = redaction.KeyWord(builtIn.Word), ExclusionLastWord = builtIn.LastWord };
        if (hits.HasFlag(RuleHits.F) && j is not null)
        {
            if (j.EqualTo is { } at)
                why = why with { EqualTo = new EqualValueAt(files[at.Entry].DisplayPath, at.Scalar.Line, at.Scalar.Column) };
            if (j.EqualToVault is { } name)
                why = why with { EqualToVault = redaction.VaultName(vault.Matcher.RedactName(name)) };
        }
        // The final review's fix 2: a setting the demotion revived (now stored) says what revived it.
        if (j is not null && judgement.Action is not ItemAction.Setting)
        {
            if (j.RevivedBy is { } by)
                why = why with { RevivedBy = new EqualValueAt(files[by.Entry].DisplayPath, by.Scalar.Line, by.Scalar.Column) };
            if (j.RevivedByVault is { } vaultName)
                why = why with { RevivedByVault = redaction.VaultName(vault.Matcher.RedactName(vaultName)) };
        }
        return why;
    }

    /// <summary>
    /// Brief B5g (#557), item 0: every value scalar a rule hit that ended with no item: a K-only silencer's (its
    /// judgement's <see cref="Judgement.Silencer"/>), or a silent exclusion cell's (hits, no item); in report order.
    /// </summary>
    private static List<SilencedValue> Silenced(List<FileJudgement> files, IReadOnlyList<ExtractItem> items,
        IReadOnlyDictionary<InputEntry, ScannedFile> byEntry, OutputRedaction redaction, IExtractVault vault)
    {
        var withItem = items.Where(i => i.Scalar is not null).Select(i => (object)i.Scalar!).ToHashSet(ReferenceEqualityComparer.Instance);
        var spans = items.Where(i => i.Scalar is not null).Select(i => (i.File.Entry, i.Scalar!.Start, i.Scalar.End)).ToHashSet();
        var silenced = new List<SilencedValue>();
        foreach (var file in files)
        {
            foreach (var j in file.Scalars.OrderBy(j => j.Scalar.Line).ThenBy(j => j.Scalar.Column))
            {
                var judgement = j.Judgement;
                if (j.MemberOnly || j.Scalar.IsKey || judgement.IsItem || withItem.Contains(j.Scalar)
                    || spans.Contains((file.Entry, j.Scalar.Start, j.Scalar.End)))
                    continue;
                if (judgement.Silencer is null && judgement.Hits is RuleHits.None)
                    continue;
                silenced.Add(new SilencedValue(byEntry[file.Entry], j.Scalar.Line, j.Scalar.Column, redaction.KeyPath(j.Scalar.Path), j.Scalar.Document,
                    j.Duplicate, Deciders.Named(Describe(j.Scalar, judgement, j, byEntry, redaction, vault), Relookup(j))));
            }
        }
        return silenced;
    }

    /// <summary>Brief B5d (#557), decision 5: the value scalars the applied attach entries name in the read files.</summary>
    private static HashSet<object> AttachScalars(OperatorRules rules, IReadOnlyList<InputEntry> entries)
    {
        var scalars = new HashSet<object>(ReferenceEqualityComparer.Instance);
        if (rules.Status is not OperatorRulesStatus.Applied)
            return scalars;
        foreach (var entry in rules.Content.AttachSettings)
        {
            if (AttachEntry.ParseKeyPart(entry.KeyPart) is not { } part)
                continue;
            foreach (var file in entries.Where(e => e.Read && e.RealPath == entry.File))
                if (SettingShapes.ScalarAt(file, part) is { } scalar)
                    scalars.Add(scalar);
        }
        return scalars;
    }

    /// <summary>B3b D6: this run's planned values (each carried stored value once), fingerprinted in process.</summary>
    private static PlannedIndex Planned(IReadOnlyList<ExtractItem> items) =>
        new(items.Where(ExtractFields.Carries).Select(i => (i.SecretName!, i.StoredValue!)).DistinctBy(p => p.Item2, StringComparer.Ordinal));

    /// <summary>
    /// B3b D5.11: the final item of an earlier item, by scalar (reference equality): the one item of that scalar that isn't
    /// an <c>elsewhere</c> item, else the <c>elsewhere</c> item that replaced it. Two non-<c>elsewhere</c> items of one scalar
    /// are an internal error.
    /// </summary>
    private static Func<ExtractItem?, ExtractItem?> Finals(IReadOnlyList<ExtractItem> items)
    {
        var byScalar = items.Where(i => i.Scalar is not null).GroupBy(i => (object)i.Scalar!, ReferenceEqualityComparer.Instance)
            .ToDictionary(g => g.Key, g => g.ToList(), ReferenceEqualityComparer.Instance);
        return old =>
        {
            if (old?.Scalar is not { } scalar || !byScalar.TryGetValue(scalar, out var group))
                return old;
            var own = group.Where(i => i.Reason is not ItemReasons.Elsewhere).ToList();
            if (own.Count > 1)
                throw new InvalidOperationException("Two items of one scalar.");
            return own.Count == 1 ? own[0] : group[0];
        };
    }

    /// <summary>B3b D5.11: the verdicts' items, their targets' items and their files re-pointed to the final ones.</summary>
    private static IReadOnlyList<SettingShapes.AttachVerdict> RePoint(IReadOnlyList<SettingShapes.AttachVerdict> verdicts,
        Func<ExtractItem?, ExtractItem?> final, Dictionary<InputEntry, ScannedFile> byEntry) =>
        [.. verdicts.Select(v => v with
        {
            File = byEntry[v.File.Entry],
            Item = final(v.Item),
            Targets = [.. v.Targets.Select(t => t with { Item = final(t.Item) })],
        })];

    /// <summary>
    /// B3b D3: each verdict with no reason: the MAC (false: <c>value-changed</c>, the item keeps its outcome), then the item
    /// attached tentatively: its judgement replaced (Attached, no reason), its naming kept aside and cleared. Two such
    /// verdicts naming one item are an internal error (unreachable: the loader refuses a duplicate location or id).
    /// </summary>
    internal static void AttachTentatively(List<ExtractItem> items, List<SettingShapes.AttachVerdict> verdicts, IExtractVault vault)
    {
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        foreach (var v in verdicts.Where(v => v.Reason is null))
            if (!seen.Add(v.Scalar ?? throw new InvalidOperationException("A suggested verdict without its scalar.")))
                throw new InvalidOperationException("Two attach entries name one item.");
        for (var k = 0; k < verdicts.Count; k++)
        {
            var v = verdicts[k];
            if (v.Reason is not null)
                continue;
            var at = items.FindIndex(i => ReferenceEquals(i.Scalar, v.Scalar));
            var item = items[at];
            if (!vault.AttachMatches(v.Entry, item.Value!))
            {
                verdicts[k] = v with { Reason = "value-changed" };
                continue;
            }
            var attached = item with
            {
                Judgement = item.Judgement with { Action = ItemAction.Attached, Reason = null, CapabilityUrlCause = false },
                ProvisionalName = new ProvisionalItem(item.Judgement, item.Name, item.SecretName, item.Reused),
            };
            attached.Name = null;
            attached.SecretName = null;
            attached.Reused = null;
            items[at] = attached;
            verdicts[k] = v with { Item = attached };
        }
    }

    /// <summary>
    /// Brief B5g (#557), item 1: a value item that is a pure repeat (<see cref="ScalarJudgement.PureRepeat"/>), stored only
    /// through its F hit (never chosen with <c>--convert</c>), whose value is all digits or shorter than 8 characters.
    /// </summary>
    private static bool IsHeldRepeat(RawItem r) =>
        r.PureRepeat && r.Source is ItemSource.Value && r.Judgement.Stored && (r.Judgement.Hits & RuleHits.Chosen) == 0
        && r.StoredValue is { } value && ShortValues.IsShortOrNumeric(value);

    /// <summary>A name a value got in this run: rendered, as the plan holds it, whether it names a previous value, and burned.</summary>
    private sealed record Named(RedactedText Name, string SecretName, bool Previous, bool Burned);

    /// <summary>A name's text without test marks (collisions compare rendered names).</summary>
    private static string Plain(RedactedText text) => string.Concat(text.Parts.Select(p => p.Text));

    private sealed record RawItem(InputEntry Entry, ItemSource Source, int Line, int Column, KeyPath Path, int Document, int Duplicate,
        Judgement Judgement, string? Value, ScannedScalar? Scalar, int Start)
    {
        /// <summary>D5: the value stored for the item (a <c>k8s-data</c> value decoded when it can be).</summary>
        public string? StoredValue { get; init; }

        /// <summary>D5: <see cref="StoredValue"/> is a <c>data:</c> value's decoding.</summary>
        public bool Decoded { get; init; }

        /// <summary>Brief B5g (#557), item 1: its scalar's <see cref="ScalarJudgement.PureRepeat"/>.</summary>
        public bool PureRepeat { get; init; }

        /// <summary>Brief B5g (#557), item 1: its scalar's <see cref="ScalarJudgement.ChosenByConvert"/>.</summary>
        public bool ChosenByConvert { get; init; }
    }

    /// <summary>One scalar's first judgement (and, after the F pass, its final one).</summary>
    internal sealed class ScalarJudgement(ScannedScalar scalar, ScalarContext? context, DetectionRules rules, Judgement judgement)
    {
        public ScannedScalar Scalar { get; } = scalar;
        public ScalarContext? Context { get; } = context;
        public DetectionRules Rules { get; } = rules;
        public Judgement Judgement { get; set; } = judgement;
        public int Duplicate { get; init; }

        /// <summary>
        /// Brief B5g (#557), item 1: a value scalar the F pass judged again whose judgement before it stored nothing (a
        /// silenced K hit and a setting count as nothing) and whose hits hold no V, entropy, Kubernetes or C hit.
        /// </summary>
        public bool PureRepeat { get; set; }

        /// <summary>
        /// The final review's fix 2: the demotion revived this setting by a value this run stores or flags: the first
        /// scalar holding it.
        /// </summary>
        public (InputEntry Entry, ScannedScalar Scalar)? RevivedBy { get; set; }

        /// <summary>The final review's fix 2: the demotion revived this setting by a vault value: the secret's name.</summary>
        public string? RevivedByVault { get; set; }

        /// <summary>Brief B5g (#557), item 1: <see cref="ExtractConversion.Apply"/> converted it (a <c>--convert</c> choice).</summary>
        public bool ChosenByConvert { get; set; }

        /// <summary>Brief B5g (#557), item 0: the F pass's reference: the first other scalar this run stores the value at.</summary>
        public (InputEntry Entry, ScannedScalar Scalar)? EqualTo { get; set; }

        /// <summary>Brief B5g (#557), item 0: the F pass's vault reference: the secret holding the value (current or previous).</summary>
        public string? EqualToVault { get; set; }

        /// <summary>
        /// Brief B5c D5: a judgement that only adds an embedded block's inner value to S (a key with a V hit, no item);
        /// the F pass skips it.
        /// </summary>
        public bool MemberOnly { get; init; }
    }

    /// <summary>A read file's judgements: its scalars (keys and values) in file order, and its suspicious comments.</summary>
    /// <remarks>
    /// Brief B6d (#580): <paramref name="ShortInner"/> holds the member-only judgements whose text is short-inner (every
    /// inner value it is a copy of is short once unwrapped); <see cref="Collect"/> hands their texts to OutputRedaction as
    /// plain members.
    /// </remarks>
    private sealed record FileJudgement(InputEntry Entry, List<ScalarJudgement> Scalars, List<(ScannedComment Comment, CommentJudgement Judged)> Comments,
        IReadOnlySet<ScalarJudgement> ShortInner);

    /// <summary>Judges one read file's scalars, keys and comments (the first judgement, before the run-wide F pass).</summary>
    private static FileJudgement JudgeFile(InputEntry entry, DetectionRules rules)
    {
        var result = entry.Result!;
        var secrets = Detection.SecretDocuments(result);
        var counts = new Dictionary<(int, string), int>();
        var scalars = new List<ScalarJudgement>();
        var shortInner = new HashSet<ScalarJudgement>();
        foreach (var scalar in result.Scalars)
        {
            // Brief B5c (#557 finding 3), D3: a Compose list entry is judged, and its duplicate counted, as its mapping form.
            var context = scalar.IsKey ? null : new ScalarContext(entry.Format!.Value, secrets.Contains(scalar.Document), entry.YamlText);
            var (judged, judgement) = scalar.IsKey ? (scalar, Detection.JudgeKey(scalar, rules)) : EnvEntries.Judge(scalar, context!, rules);
            var key = (judged.Document, KeyPathText.Canonical(judged.Path) + (judged.IsKey ? ".[key]" : ""));
            var duplicate = counts[key] = counts.GetValueOrDefault(key) + 1;
            // Brief B5c (#557 finding 5), D5: a literal or folded block that reads as configuration with a secret-named key
            // is one suspicious item; its inner values join S through member-only key judgements (and their copies).
            // Brief B6c (#580), item 4: a block a rule already judges (stored, left in place as a block) is read too; its
            // inner values join S the same way, and its own judgement doesn't change. Brief B6d (#580), the owner's
            // decision of 2026-12-23: a short inner value and its copies join the plain short-inner list instead (below).
            var inner = (IReadOnlyList<string>)[];
            if (!judged.IsKey && entry.Format is InputFormat.Yaml && entry.YamlText is { } yamlText
                && judged.Style is ScannedStyle.Literal or ScannedStyle.Folded && EmbeddedConfig.Judge(judged, yamlText, rules) is (true, var values))
            {
                if (judgement.Action is ItemAction.None)
                    judgement = new Judgement(RuleHits.None, TableRow.None, TableCell.Suspicious, ItemAction.Suspicious, EmbeddedConfig.Reason, false);
                inner = values;
            }
            scalars.Add(new ScalarJudgement(judged, context, rules, judgement) { Duplicate = duplicate });
            var member = new Judgement(RuleHits.V, TableRow.None, TableCell.Silent, ItemAction.None, null, false);
            // Brief B5e (#557) item 1, the owner's decision of 2026-12-14: every inner value and copy joins the redaction,
            // whatever its length. Brief B6d (#580), the owner's decision of 2026-12-23: a text is short-inner (a plain
            // member, which doesn't hide an ordinary key name) when every inner value it is a copy of is short once
            // unwrapped (ShortValues.IsShortOrNumeric); a copy of any long inner value is secret, whatever its own length.
            var texts = new List<string>();
            var longCopies = new HashSet<string>(StringComparer.Ordinal);
            foreach (var value in inner)
            {
                var isLong = !ShortValues.IsShortOrNumeric(Unwrapped(value));
                foreach (var text in ValueShapes.Copies(value).Select(c => c.Text).Where(t => t.Length > 0))
                {
                    if (!texts.Contains(text, StringComparer.Ordinal))
                        texts.Add(text);
                    if (isLong)
                        longCopies.Add(text);
                }
            }
            foreach (var text in texts)
            {
                var memberOnly = new ScalarJudgement(judged with { IsKey = true, Value = text }, null, rules, member) { MemberOnly = true };
                scalars.Add(memberOnly);
                if (!longCopies.Contains(text))
                    shortInner.Add(memberOnly);
            }
        }
        var comments = new List<(ScannedComment, CommentJudgement)>();
        // Brief B5b (#557), item 8: the file's comments judged together (an own-line PEM header needs a body in its block).
        foreach (var (comment, judged) in result.Comments.Zip(Detection.JudgeComments(result.Comments, entry.YamlText, rules)))
        {
            if (judged.Suspicious)
                comments.Add((comment, judged));
        }
        return new FileJudgement(entry, scalars, comments, shortInner);
    }

    /// <summary>
    /// Brief B6d (#580): an inner value as its length is judged: surrounding whitespace and line breaks trimmed, then one
    /// pair of matching <c>"</c> or <c>'</c> removed, then trimmed again (<c>"  root  "</c> is <c>root</c>).
    /// </summary>
    private static string Unwrapped(string value)
    {
        var trimmed = value.Trim();
        if (trimmed.Length >= 2 && trimmed[0] is '"' or '\'' && trimmed[^1] == trimmed[0])
            trimmed = trimmed[1..^1].Trim();
        return trimmed;
    }

    /// <summary>
    /// D4: the run-wide F pass. A value scalar whose whole stored value (D5) is a current or previous vault value, or a
    /// value this run stores, gets F and is judged again; a key the same. One pass: an F hit adds no new value.
    /// </summary>
    private static void RuleF(List<FileJudgement> files, IExtractVault vault)
    {
        // The values this run stores (each stored item's stored value), with the scalars storing them in file order, so a
        // scalar is never F by its own value. Brief B5g (#557), item 0: the first other one is the explanation's reference.
        var planned = new Dictionary<string, List<(InputEntry Entry, ScannedScalar Scalar)>>(StringComparer.Ordinal);
        foreach (var file in files)
            foreach (var j in file.Scalars)
                if (StoredBy(j) is { } value)
                {
                    if (!planned.TryGetValue(value, out var at))
                        planned[value] = at = [];
                    at.Add((file.Entry, j.Scalar));
                }
        bool IsF(ScalarJudgement j, string value, bool own)
        {
            if (value.Length == 0)
                return false;
            var stores = planned.GetValueOrDefault(value);
            var inVault = vault.Find(value) is { Kind: VaultMatchKind.Current or VaultMatchKind.Previous } match ? match.Name : null;
            if ((stores?.Count ?? 0) - (own ? 1 : 0) <= 0 && inVault is null)
                return false;
            j.EqualTo = stores?.FirstOrDefault(s => !ReferenceEquals(s.Scalar, j.Scalar)) is { Scalar: not null } other ? other : null;
            j.EqualToVault = inVault;
            return true;
        }
        foreach (var file in files)
        {
            foreach (var j in file.Scalars)
            {
                if (j.MemberOnly) continue;
                var own = StoredBy(j);
                if (j.Scalar.IsKey)
                {
                    if (j.Scalar.Value is { } text && IsF(j, text, own is not null))
                        j.Judgement = Detection.JudgeKey(j.Scalar, j.Rules, f: true);
                    continue;
                }
                if (StoredValueOf(j.Scalar, j.Context!) is { } value && IsF(j, value, own is not null))
                {
                    // Brief B5g (#557), item 1: whether it would be stored without its F hit (judged before F, from its own hits).
                    var first = j.Judgement;
                    j.Judgement = Detection.Judge(j.Scalar, j.Context!, j.Rules, f: true);
                    j.PureRepeat = !first.Stored && (j.Judgement.Hits & ShortValues.ShapeHits) == 0;
                }
            }
        }
    }

    /// <summary>
    /// Brief B5b (#557), item 1: the fail-closed demotion, a fixed point. A setting whose value, copies, key path or field
    /// name holds a stored vault value, or a value this run stores or flags (every stored judgement's stored value, a
    /// demoted setting's included, and every suspicious value), gets its stored outcome back; repeated until a pass demotes
    /// nothing (at most one pass per setting). A demoted value feeds no F pass: ElsewhereScan finds its repeats.
    /// </summary>
    private static void DemoteSettings(List<FileJudgement> files, IExtractVault vault)
    {
        if (!SettingShapes.DemoteForTests)
            return;
        var all = files.SelectMany(f => f.Scalars).ToList();
        var settings = all.Where(j => j.Judgement.Action is ItemAction.Setting).ToList();
        for (var pass = 0; pass < settings.Count; pass++)
        {
            // The final review's fix 2: each known value's first scalar, for the revived setting's explanation.
            var knownAt = new Dictionary<string, (InputEntry Entry, ScannedScalar Scalar)>(StringComparer.Ordinal);
            foreach (var file in files)
                foreach (var j in file.Scalars)
                    if ((StoredBy(j) ?? (j.Judgement.Action is ItemAction.Suspicious ? j.Scalar.Value : null)) is { Length: > 0 } v)
                        knownAt.TryAdd(v, (file.Entry, j.Scalar));
            // Brief B5g (#557), item 1: revived only by a contained value that is not all digits and is 8 characters or longer.
            List<string> reviving = [.. knownAt.Keys.Where(v => !ShortValues.IsShortOrNumeric(v))];
            var demoted = false;
            foreach (var j in settings.Where(j => j.Judgement.Action is ItemAction.Setting))
            {
                if (SettingShapes.RevivingValue(j.Scalar.Value!, j.Scalar.Path, reviving, vault) is not { } reviver)
                    continue;
                j.RevivedBy = reviver.Other is { } k ? knownAt[reviving[k]] : null;
                j.RevivedByVault = reviver.VaultName;
                // Brief B6b-3 (#580): revived is a run fact; the table gives the judgement (the setting's cell's).
                Relook(j, RunFacts.Revived);
                demoted = true;
            }
            if (!demoted)
                break;
        }
    }

    /// <summary>
    /// D3 (GLM r2 I1): a converted split entry whose name holds a stored vault value or a value this run stores is left in
    /// place (<c>position</c>), as at cbcc4e2; called once after every step that can still make a judgement Converted.
    /// </summary>
    private static void CheckEnvNames(IEnumerable<ScalarJudgement> judgements, IExtractVault vault)
    {
        var all = judgements.ToList();
        var planned = all.Where(j => j.Judgement.Stored)
            .Select(j => j.Scalar.IsKey ? j.Scalar.Value : StoredValueOf(j.Scalar, j.Context!))
            .OfType<string>().Where(v => v.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        foreach (var j in all)
        {
            if (j.Scalar.IsKey || j.Scalar.Env is null || j.Judgement.Action is not ItemAction.Converted
                || j.Scalar.Path.Segment is not { Text: { } name })
                continue;
            var parts = name.Split(['_', '.', '-']);
            if (vault.ContainsStored(name)
                || planned.Any(v => parts.Contains(v, StringComparer.Ordinal) || (v.Length >= 4 && name.Contains(v, StringComparison.Ordinal))))
                Relook(j, RunFacts.EnvNameKnown); // Brief B6b-3 (#580): a run fact; the table leaves it in place.
        }
    }

    /// <summary>
    /// Brief B6b-3 (#580): the run facts each value scalar's judgement was last looked up with by a pass
    /// (<see cref="Relook"/>), beside its <see cref="ScalarJudgement"/> (a shared declaration, which can't carry
    /// them; the env-name fact can't be read back from the judgement it changed). Keyed by reference, held weakly.
    /// </summary>
    private static readonly ConditionalWeakTable<ScalarJudgement, StrongBox<RunFacts>> RunFactsCarried = new();

    /// <summary>Brief B6b-3 (#580): the run facts <paramref name="j"/>'s judgement was last looked up with (none before any pass's).</summary>
    internal static RunFacts RunFactsOf(ScalarJudgement j) =>
        RunFactsCarried.TryGetValue(j, out var carried) ? carried.Value : RunFacts.None;

    /// <summary>
    /// Brief B6b-3 (#580), item 1: a pass's re-judgement of a value scalar. The pass adds <paramref name="add"/> to the run
    /// facts the scalar already has and the scalar is looked up again (<see cref="Detection.Decide"/>, its F hit kept as
    /// <c>f</c>); the decision is recorded (<see cref="DecisionTable.DecidedForTests"/>) and its judgement applied.
    /// </summary>
    internal static void Relook(ScalarJudgement j, RunFacts add)
    {
        var run = RunFactsOf(j) | add;
        var decision = Detection.Decide(j.Scalar, j.Context!, j.Rules, j.Judgement.Hits.HasFlag(RuleHits.F), run);
        DecisionTable.DecidedForTests?.Invoke(decision);
        RunFactsCarried.AddOrUpdate(j, new StrongBox<RunFacts>(run));
        j.Judgement = decision.Judgement;
    }

    /// <summary>The value a scalar's first judgement stores, or null: a stored value item's stored value (D5), a key item's text.</summary>
    private static string? StoredBy(ScalarJudgement j)
    {
        if (j.Scalar.IsKey)
            return j.Judgement.IsItem && j.Judgement.Action is ItemAction.LeftInPlace ? j.Scalar.Value : null;
        return j.Judgement.Stored ? StoredValueOf(j.Scalar, j.Context!) : null;
    }

    /// <summary>
    /// The run's raw items and S, N and quiet members from one file's judgements (brief B5a, D2: a value with a hit goes
    /// into S when its judgement is an item, into the quiet list otherwise, each with the same additions). Brief B6d
    /// (#580), the owner's decision of 2026-12-23: an embedded block's short-inner member texts go into the short-inner
    /// list (plain members), a long inner value's copies into S (shorter than 4 characters: the short list).
    /// </summary>
    private static void Collect(FileJudgement file, List<string> s, List<string> shortS, List<string> shortInner, List<string> n, List<string> quiet,
        List<RawItem> raw)
    {
        var entry = file.Entry;
        var fileItems = new List<RawItem>();
        foreach (var j in file.Scalars)
        {
            var scalar = j.Scalar;
            var judgement = j.Judgement;
            if (scalar.IsKey)
            {
                // Brief B6d (#580), the owner's decision of 2026-12-23: an embedded block's short-inner member text goes to
                // the plain short-inner list. Brief B5e (#557) item 1: a copy of a long inner value shorter than 4
                // characters goes to the short list (secret, without its encoded forms).
                if (judgement.Hits is not RuleHits.None && scalar.Value is { Length: > 0 } text)
                    (j.MemberOnly && file.ShortInner.Contains(j) ? shortInner
                        : j.MemberOnly && text.Length < OutputRedaction.ShortMemberLength ? shortS : s).Add(text);
                if (judgement.IsItem)
                    fileItems.Add(new(entry, ItemSource.Key, scalar.Line, scalar.Column, scalar.Path, scalar.Document, j.Duplicate, judgement,
                        scalar.Value, scalar, scalar.Start) { StoredValue = scalar.Value });
                continue;
            }
            if (scalar.Value is { Length: > 0 } value)
            {
                if (judgement.Hits is not RuleHits.None)
                {
                    var members = judgement.IsItem ? s : quiet;
                    members.Add(value);
                    foreach (var copy in ValueShapes.Copies(value).Skip(1))
                        if (copy.Text != value && copy.Text.Length > 0)
                            members.Add(copy.Text);
                    if (judgement.Hits.HasFlag(RuleHits.Kubernetes) && Detection.IsKubernetesDataPath(scalar.Path, out var underData) && underData
                        && StrictBase64Utf8(value) is { Length: > 0 } decoded)
                        members.Add(decoded);
                }
                else
                {
                    n.Add(value);
                }
            }
            if (judgement.IsItem)
                fileItems.Add(new(entry, ItemSource.Value, scalar.Line, scalar.Column, scalar.Path, scalar.Document, j.Duplicate, judgement,
                    scalar.Value, scalar, scalar.Start)
                {
                    StoredValue = StoredValueOf(scalar, j.Context!), Decoded = DecodedData(scalar, j.Context!) is not null, PureRepeat = j.PureRepeat,
                    ChosenByConvert = j.ChosenByConvert,
                });
        }
        foreach (var (comment, judged) in file.Comments)
        {
            s.AddRange(judged.MatchTexts);
            fileItems.Add(new(entry, ItemSource.Comment, comment.Line, comment.Column, KeyPath.Root, 0, 0,
                new Judgement(RuleHits.V, TableRow.None, TableCell.Suspicious, ItemAction.Suspicious, null, false), null, null, comment.Start));
        }
        raw.AddRange(fileItems.OrderBy(i => i.Line).ThenBy(i => i.Column));
    }

    /// <summary>
    /// D5: the value a value scalar's item stores: for a <c>data:</c> value of a Kubernetes Secret its strict base64
    /// decoding when that is text the vault accepts (non-empty, at most <see cref="Validation.MaxIngestedLength"/>
    /// characters, no U+0000: B3a's fail-closed addition of import's NUL rule), otherwise the scalar's value as written.
    /// </summary>
    internal static string? StoredValueOf(ScannedScalar scalar, ScalarContext context) =>
        DecodedData(scalar, context) ?? scalar.Value;

    /// <summary>D5's decoded value of a <c>data:</c> scalar, or null when it is stored as written (or isn't one).</summary>
    internal static string? DecodedData(ScannedScalar scalar, ScalarContext context)
    {
        if (!context.KubernetesSecret || !Detection.IsKubernetesDataPath(scalar.Path, out var underData) || !underData
            || scalar.Value is not { } value)
            return null;
        return StrictBase64Utf8(value) is { Length: > 0 and <= Validation.MaxIngestedLength } decoded && !decoded.Contains('\0') ? decoded : null;
    }

    /// <summary>A <c>data:</c> value's strict base64 decoding (RFC 4648 with padding, no white space), when valid UTF-8.</summary>
    internal static string? StrictBase64Utf8(string value)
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

    /// <summary>
    /// D11's <c>&lt;k&gt;</c>: the last key's raw text, in YAML as written when it is a simple key, else double-quoted; in JSON
    /// a JSON string. Null (the move-it-out advice) for a key item, a <c>k8s-data</c> item, an index as the last segment, the
    /// root, a key outside printable ASCII, one D7's output rule matches, or (brief B4b, D9) a JSON number: a JSON string
    /// marker would fill it back as a string and change the setting's type.
    /// </summary>
    private static RedactedText? Advice(OutputRedaction redaction, RawItem r)
    {
        if (r.Scalar?.Env is not null)
            return null; // Brief B5c D3 (GLM r1 I8): a mapping-style edit is invalid inside a Compose list.
        if (r.Source is not ItemSource.Value || r.Judgement.Reason is ItemReasons.K8sData or ItemReasons.Key)
            return null;
        if (r.Entry.Format is InputFormat.Json && r.Scalar?.JsonType is System.Text.Json.JsonTokenType.Number)
            return null;
        if (r.Path.Segment is not { Text: { } key } || key.Any(c => c is < ' ' or > '~'))
            return null;
        if (redaction.Matches(key))
            return null;
        string text;
        if (r.Entry.Format is InputFormat.Json)
            text = "\"" + System.Text.Json.JsonEncodedText.Encode(key).ToString() + "\"";
        else if (System.Text.RegularExpressions.Regex.IsMatch(key, @"\A[A-Za-z0-9_][A-Za-z0-9_.-]*\z"))
            text = key;
        else
            text = "\"" + key.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        return redaction.Judged(text) ?? null;
    }
}
