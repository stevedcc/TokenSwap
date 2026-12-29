using SecretLocator;
using TswapCore.Fields;

namespace TswapCore.Extract;

/// <summary>Brief B3b (#171), D5: one surviving attachment. ToString prints "AttachedSetting".</summary>
public sealed record AttachedSetting(ExtractItem Setting, RedactedText TargetName, RedactedText Field)
{
    /// <summary>The target's secret name (never printed).</summary>
    internal string RecordName { get; init; } = "";

    /// <summary>The edit appended to that record (with its Who).</summary>
    internal FieldEdit Edit { get; init; } = null!;

    public override string ToString() => "AttachedSetting";
}

/// <summary>
/// Brief B3b (#171), D5: the field plan of a real run's tentatively attached items (design "Writing an operator-attached
/// field"): each attachment's own checks, ownership, the caps trial, and the revert of an item left with none. Prints
/// nothing; keeps no exception text.
/// </summary>
internal static class AttachFields
{
    public const string FieldKept = "field-kept";
    public const string FieldNameCollision = "field-name-collision";
    public const string FieldSkippedName = "field-skipped-name";
    public const string FieldSkippedValue = "field-skipped-value";
    public const string FieldSkippedLabel = "field-skipped-label";
    public const string FieldSkippedSecret = "field-skipped-secret";
    public const string FieldSkippedCap = "field-skipped-cap";

    /// <summary>D7's seven field note codes.</summary>
    public static readonly IReadOnlyList<string> Codes =
        [FieldKept, FieldNameCollision, FieldSkippedName, FieldSkippedValue, FieldSkippedLabel, FieldSkippedSecret, FieldSkippedCap];

    internal sealed record Result(List<AttachedSetting> Attached, List<ExtractItem> Reverted, List<ExtractNote> Notes);

    /// <summary>
    /// Test seam: when set, Plan treats every attachment as field-kept in a call with secondPass true, and only there.
    /// secondPass changes nothing else in Plan: it only gates this seam.
    /// </summary>
    internal static bool SecondPassForTests;

    private sealed record Pending(ExtractItem Item, SettingShapes.Target Target, string Record, FieldEdit Edit, RedactedText Field);

    /// <summary>
    /// D5.1-D5.8 over the tentatively attached items, found in items by each verdict's Scalar (never by its Item
    /// reference); records is changed in place; a reverted item is replaced in items (D5.6).
    /// </summary>
    internal static Result Plan(List<ExtractItem> items, IReadOnlyList<SettingShapes.AttachVerdict> verdicts,
        List<PlannedRecord> records, IExtractVault vault, PlannedIndex planned, FieldWho who,
        Func<string, FieldWho> attachWho, OutputRedaction redaction, bool secondPass)
    {
        var result = new Result([], [], []);
        var byScalar = verdicts.Where(v => v.Reason is null && v.Scalar is not null)
            .ToDictionary(v => (object)v.Scalar!, ReferenceEqualityComparer.Instance);
        var attachedItems = items.Where(i => i.Action is ItemAction.Attached && i.Scalar is not null && byScalar.ContainsKey(i.Scalar)).ToList();
        var pending = new List<Pending>();
        var claimed = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);

        foreach (var item in attachedItems)
        {
            var verdict = byScalar[item.Scalar!];
            var id = verdict.Entry.Id;
            var fieldName = SettingShapes.AttachFieldName(KeyWords.LastKey(item.Path) ?? "");
            var field = redaction.Judged(fieldName) ?? OutputRedaction.Generated("[field]");
            var value = FieldRules.NormaliseValue(item.Value!);
            FieldWho? attachLabel = null;
            try
            {
                attachLabel = attachWho(id);
            }
            catch (TswapException)
            {
                // D5.1: a refused label is field-skipped-label for each target; its text is never kept.
            }
            foreach (var target in verdict.Targets)
            {
                var recordName = target.SecretName!;
                void Note(string code, RedactedText? label = null) =>
                    result.Notes.Add(new ExtractNote(item.File, item.Line, item.KeyPathText, item.Document, item.Duplicate, code, null)
                        { Code = code, Name = target.Name, Field = field, Label = label, Scalar = item.Scalar });

                // D5.3: the attachment's own checks, each dropping this attachment only.
                if (FieldRules.ValidateName(fieldName) is not null)
                {
                    Note(FieldSkippedName);
                    continue;
                }
                if (FieldRules.ValidateValue(value) is not null)
                {
                    Note(FieldSkippedValue);
                    continue;
                }
                if (attachLabel is null)
                {
                    Note(FieldSkippedLabel);
                    continue;
                }
                if (FieldSecretCheck.Refusal(vault.Index, planned.Index, recordName, fieldName, value) is not null)
                {
                    // Brief B5b (#557), item 1: a setting reverts unstored, so a secret value in one would stay in the file;
                    // the demotion's vault and planned checks make this unreachable.
                    if (item.ProvisionalName?.Judgement.Action is ItemAction.Setting)
                        throw new InvalidOperationException("A setting holding a secret value reached attach.");
                    Note(FieldSkippedSecret);
                    continue;
                }

                // D5.2: the record (a marker target with no planned record gets a reused one of its own).
                var index = records.FindIndex(r => r.Name == recordName);
                if (index < 0)
                {
                    records.Add(new PlannedRecord(recordName, false, [])
                        { ShownName = target.Name, ShownPath = item.File.DisplayPath, MarkerTarget = true });
                    index = records.Count - 1;
                }
                var record = records[index];

                // D5.4: ownership, judged on the record before this run.
                var existing = record.IsNew ? null : vault.Fields(recordName)?.Get(fieldName);
                if (secondPass && SecondPassForTests)
                {
                    Note(FieldKept);
                    continue;
                }
                if (existing is not null && (existing.Deleted || existing.Who.By != "extract:" + id))
                {
                    Note(FieldKept, existing.Deleted || existing.Who.By is not { } by ? null
                        : redaction.Judged(vault.Matcher.RedactName(by)) ?? OutputRedaction.Generated("[label]"));
                    continue;
                }
                if (!(claimed.TryGetValue(recordName, out var names) ? names : claimed[recordName] = new(StringComparer.Ordinal)).Add(fieldName))
                {
                    Note(FieldNameCollision);
                    continue;
                }
                pending.Add(new Pending(item, target, recordName, new FieldEdit(fieldName, value) { Who = attachLabel }, field));
            }
        }

        // D5.5: the caps trial per record, the attachments dropped in reverse order.
        foreach (var name in pending.Select(p => p.Record).Distinct(StringComparer.Ordinal).ToList())
        {
            var record = records.First(r => r.Name == name);
            var before = (record.IsNew ? null : vault.Fields(name)) ?? new FieldSet(Keyring.Stamp.Zero, []);
            var mine = pending.Where(p => p.Record == name).ToList();
            while (mine.Count > 0 && !ExtractFields.Fits(before, [.. record.Edits, .. mine.Select(p => p.Edit)], who, name))
            {
                var dropped = mine[^1];
                mine.RemoveAt(mine.Count - 1);
                pending.Remove(dropped);
                result.Notes.Add(new ExtractNote(dropped.Item.File, dropped.Item.Line, dropped.Item.KeyPathText, dropped.Item.Document,
                    dropped.Item.Duplicate, FieldSkippedCap, null)
                    { Code = FieldSkippedCap, Name = dropped.Target.Name, Field = dropped.Field, Scalar = dropped.Item.Scalar });
            }
        }

        // D5.6: an item with no surviving attachment reverts to its naming and original judgement.
        foreach (var item in attachedItems)
        {
            if (pending.Any(p => ReferenceEquals(p.Item, item)))
                continue;
            var at = items.FindIndex(i => ReferenceEquals(i, item));
            items[at] = Revert(item);
            result.Reverted.Add(items[at]);
        }

        // D5.7: the surviving edits after each record's own, in order.
        foreach (var p in pending)
        {
            var index = records.FindIndex(r => r.Name == p.Record);
            records[index] = records[index] with { Edits = [.. records[index].Edits, p.Edit] };
            result.Attached.Add(new AttachedSetting(p.Item, p.Target.Name, p.Field) { RecordName = p.Record, Edit = p.Edit });
        }
        // A marker-target record that got no surviving attachment is no record of this run.
        records.RemoveAll(r => r.MarkerTarget && r.Edits.Count == 0);
        return result;
    }

    /// <summary>D5.6: the item as the naming loop left it.</summary>
    internal static ExtractItem Revert(ExtractItem item)
    {
        var provisional = item.ProvisionalName ?? throw new InvalidOperationException("An attached item without its naming.");
        var reverted = item with { Judgement = provisional.Judgement, ProvisionalName = null };
        reverted.Name = provisional.Name;
        reverted.SecretName = provisional.SecretName;
        reverted.Reused = provisional.Reused;
        return reverted;
    }

    /// <summary>D5.10: withdraws every attachment of the given items from records and attached.</summary>
    internal static void Withdraw(IReadOnlySet<ExtractItem> settings, List<PlannedRecord> records, List<AttachedSetting> attached)
    {
        foreach (var a in attached.Where(a => settings.Contains(a.Setting)).ToList())
        {
            var index = records.FindIndex(r => r.Name == a.RecordName);
            if (index >= 0)
                records[index] = records[index] with { Edits = [.. records[index].Edits.Where(e => !ReferenceEquals(e, a.Edit))] };
            attached.Remove(a);
        }
        records.RemoveAll(r => r.MarkerTarget && r.Edits.Count == 0);
    }
}
