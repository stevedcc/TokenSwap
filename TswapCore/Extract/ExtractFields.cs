using System.Security.Cryptography;
using System.Text;
using SecretLocator;
using SecretLocator.Yaml;
using TswapCore.Fields;
using TswapCore.Fingerprints;
using TswapCore.Keyring;

namespace TswapCore.Extract;

/// <summary>A record this run writes. ToString prints the name and the edit names, never a value.</summary>
public sealed record PlannedRecord(string Name, bool IsNew, IReadOnlyList<FieldEdit> Edits)
{
    /// <summary>The value a new record stores (never printed).</summary>
    public string? Value { get; internal init; }

    /// <summary>
    /// Brief B3b (#171), D5.7: the record's rendered name (its first item's, or the marker target's) for the planning-window
    /// text. Public to read (TswapCli's staging reads it), set inside TswapCore only (controller ruling 2026-12-08).
    /// </summary>
    public RedactedText ShownName { get; internal init; } = OutputRedaction.Generated("[name]");

    /// <summary>Brief B3b (#171), D5.7: the display path of its first item's file (or the setting's) for the VerifyFailed text.</summary>
    public RedactedText ShownPath { get; internal init; } = OutputRedaction.Generated("[path]");

    /// <summary>Brief B3b (#171), D5.2: a record made only for a live marker target's attachments (D5.10 removes it when empty).</summary>
    internal bool MarkerTarget { get; init; }

    public override string ToString() => $"PlannedRecord({Name}, {(IsNew ? "new" : "reused")}, [{string.Join(", ", Edits.Select(e => e.Name))}])";
}

/// <summary>
/// Brief B3a (#171), D7/D8: this run's planned values fingerprinted in process under a random key, as
/// <c>Redact.WithMatcher</c> does. It serves D6's <see cref="FieldSecretCheck"/>, D8's elsewhere scan and staging's
/// recomputed edits; <see cref="Dispose"/> zeroes the key (after staging). ToString prints counts only.
/// </summary>
public sealed class PlannedIndex : IDisposable
{
    private readonly byte[] _key;
    private readonly FingerprintKeys _keys;

    internal PlannedIndex(IEnumerable<(string Name, string Value)> values)
    {
        _key = RandomNumberGenerator.GetBytes(32);
        _keys = FingerprintKeys.Derive(_key);
        var sets = new List<(string, bool, FingerprintSet)>();
        foreach (var (name, value) in values)
        {
            var bytes = Encoding.UTF8.GetBytes(value);
            try { sets.Add((name, false, Fingerprinter.Compute(bytes, _keys))); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        Count = sets.Count;
        Index = FingerprintIndex.Build(sets, _keys);
        Matcher = new SecretMatcher(Index, new HashSet<string>(StringComparer.Ordinal));
    }

    public int Count { get; }

    public FingerprintIndex Index { get; }

    public SecretMatcher Matcher { get; }

    /// <summary>Brief B3c (#171), D5.6: test accessor, true once <see cref="Dispose"/> ran.</summary>
    internal bool Disposed { get; private set; }

    public void Dispose()
    {
        _keys.Dispose();
        CryptographicOperations.ZeroMemory(_key);
        Disposed = true;
    }

    public override string ToString() => $"PlannedIndex({Count} values)";
}

/// <summary>
/// Brief B3a (#171), D6: the fields each planned record carries (<c>consumers</c>, <c>kind</c>, <c>plain-type</c>), the
/// <c>type-conflict</c> and unrecordable <c>style-not-exact</c> decisions, and the caps trial. Prints nothing; keeps no
/// exception text.
/// </summary>
public static class ExtractFields
{
    public const string Consumers = "consumers";
    public const string Kind = "kind";

    /// <summary>The planned records, in order of each name's first item, and the notes the caps and checks left.</summary>
    internal sealed record Result(List<PlannedRecord> Records, List<ExtractNote> Notes);

    /// <summary>An item that carries a record's name (converted, or left in place and stored), not an elsewhere item.</summary>
    internal static bool Carries(ExtractItem item) =>
        item.SecretName is not null && item.Stored && item.Action is ItemAction.Converted or ItemAction.LeftInPlace
        && item.Reason is not ItemReasons.Elsewhere;

    /// <summary>
    /// A value occurrence that a marker would fill with <c>:plain</c> (D7): a plain YAML value, or (B4b D5) a JSON number,
    /// whose stored value is its token text. Brief B5c D4 (GLM r1 C3): not a split Compose list entry (its env marker
    /// writes the value as text after '=', so it records no plain-type).
    /// </summary>
    internal static bool IsPlain(ExtractItem item) =>
        item.Action is ItemAction.Converted && item.Source is ItemSource.Value
        && ((item.File.Entry.Format is InputFormat.Yaml && item.Scalar?.Style is ScannedStyle.Plain && item.Scalar?.Env is null)
            || (item.File.Entry.Format is InputFormat.Json && item.Scalar?.JsonType is System.Text.Json.JsonTokenType.Number));

    /// <summary>
    /// D6 over the named items. <paramref name="items"/> is changed in place where an occurrence is left in place
    /// (<c>type-conflict</c>, or <c>style-not-exact</c> for an unrecordable plain-type or a dropped one).
    /// </summary>
    internal static Result Plan(List<ExtractItem> items, IExtractVault vault, FieldWho who, PlannedIndex planned)
    {
        var records = new List<PlannedRecord>();
        var notes = new List<ExtractNote>();
        var order = new List<string>();
        var byName = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        for (var i = 0; i < items.Count; i++)
        {
            if (!Carries(items[i]))
                continue;
            if (!byName.TryGetValue(items[i].SecretName!, out var list))
            {
                byName[items[i].SecretName!] = list = [];
                order.Add(items[i].SecretName!);
            }
            list.Add(i);
        }
        foreach (var name in order)
        {
            var indexes = byName[name];
            var first = items[indexes[0]];
            var isNew = first.Reused == "new";
            var before = (isNew ? null : vault.Fields(name)) ?? new FieldSet(Stamp.Zero, []);

            // plain-type (D6): unrecordable pairs first, then the recorded type, then each plain occurrence against it.
            foreach (var i in indexes.Where(i => IsPlain(items[i])))
                if (!YamlTypes.TryParsePlainType(YamlTypes.PlainTypeOf(items[i].StoredValue!), out _, out _))
                    items[i] = LeftInPlace(items[i], ItemReasons.StyleNotExact);
            var plain = indexes.Where(i => IsPlain(items[i])).ToList();
            var existing = before.Get(FieldRules.PlainTypeField) is { Deleted: false, Value: { } v } ? v : null;
            var recorded = existing
                ?? plain.Where(i => !items[i].Previous).Select(i => YamlTypes.PlainTypeOf(items[i].StoredValue!)).FirstOrDefault()
                ?? plain.Select(i => YamlTypes.PlainTypeOf(items[i].StoredValue!)).FirstOrDefault();
            foreach (var i in plain)
                if (YamlTypes.PlainTypeOf(items[i].StoredValue!) != recorded)
                    items[i] = LeftInPlace(items[i], ItemReasons.TypeConflict);
            plain = [.. plain.Where(i => IsPlain(items[i]))];
            string? plainType = existing is null && plain.Count > 0 ? recorded : null;

            // kind (D6): new secrets only, a built-in rule, the first that applies.
            string? kind = null;
            if (isNew && first.StoredValue is { } value)
            {
                var last = KeyWords.LastKey(first.Path);
                kind = ValueShapes.BuiltInKind(value)
                    ?? (first.Source is ItemSource.Value && last is not null && KeyWords.IsPasswordWord(KeyWords.Words(last)) ? "password" : null);
            }

            // consumers (D6): the existing lines, then this run's, each checked on its own.
            var lines = before.Get(Consumers) is { Deleted: false, Value: { } c } ? c.Split('\n').ToList() : [];
            var added = new List<(string Line, int Item)>();
            foreach (var i in indexes)
            {
                var line = ConsumerLine(items[i]);
                if (line is null || lines.Concat(added.Select(a => a.Line)).Any(l => FieldRules.NormaliseValue(l) == FieldRules.NormaliseValue(line)))
                    continue;
                var joined = string.Join('\n', lines.Concat(added.Select(a => a.Line)).Append(line));
                // PR #530 r1 (GLM M1): a line break in a path would make one line two, and a rerun would add it again.
                var lineBreak = line.IndexOfAny(['\n', '\r']) >= 0;
                if (lineBreak
                    || FieldRules.ValidateValue(joined) is not null || FieldRules.ValidateValue(line) is not null
                    || FieldSecretCheck.Refusal(vault.Index, planned.Index, name, Consumers, line) is not null)
                {
                    notes.Add(Skipped(items[i], first, lineBreak ? LineBreak : ConsumersSkipped));
                    continue;
                }
                added.Add((line, i));
            }

            // The caps trial (D6): consumers lines dropped last first, then kind, then plain-type.
            List<FieldEdit> Edits() =>
            [
                .. added.Count > 0 ? [new FieldEdit(Consumers, string.Join('\n', lines.Concat(added.Select(a => a.Line))))] : Array.Empty<FieldEdit>(),
                .. kind is not null ? [new FieldEdit(Kind, kind)] : Array.Empty<FieldEdit>(),
                .. plainType is not null ? [new FieldEdit(FieldRules.PlainTypeField, plainType)] : Array.Empty<FieldEdit>(),
            ];
            while (!Fits(before, Edits(), who, name))
            {
                if (added.Count > 0)
                {
                    notes.Add(Skipped(items[added[^1].Item], first));
                    added.RemoveAt(added.Count - 1);
                }
                else if (kind is not null)
                {
                    kind = null;
                }
                else if (plainType is not null)
                {
                    plainType = null;
                    foreach (var i in plain)
                        items[i] = LeftInPlace(items[i], ItemReasons.StyleNotExact);
                }
                else
                {
                    break;
                }
            }
            records.Add(new PlannedRecord(name, isNew, Edits())
                { Value = isNew ? first.StoredValue : null, ShownName = first.Name!, ShownPath = first.File.DisplayPath });
        }
        return new Result(records, notes);
    }

    /// <summary>
    /// #531: after D7's trial, a planned <c>plain-type</c> whose every plain occurrence was refused (a number-shaped
    /// string, a file too long to rewrite) is dropped: no marker of this run fills it plain. Kept for a name in <paramref name="marked"/> (the names the
    /// markers in the files read already hold): such a marker may be a <c>:plain</c> one that can't be filled without it.
    /// </summary>
    internal static void DropUnusedPlainTypes(List<PlannedRecord> records, IReadOnlyList<ExtractItem> items, IReadOnlySet<string> marked)
    {
        var used = items.Where(IsPlain).Select(i => i.SecretName).ToHashSet(StringComparer.Ordinal);
        for (var i = 0; i < records.Count; i++)
            if (!used.Contains(records[i].Name) && !marked.Contains(records[i].Name) && records[i].Edits.Any(e => e.Name == FieldRules.PlainTypeField))
                records[i] = records[i] with { Edits = [.. records[i].Edits.Where(e => e.Name != FieldRules.PlainTypeField)] };
    }

    /// <summary>
    /// D6's caps trial: <see cref="FieldEdits.Apply"/>, pure, caps on; a cap refusal is false (its text dropped). A field
    /// rule refusal can't happen after D6's own checks, so it is an internal error.
    /// </summary>
    public static bool Fits(FieldSet before, IReadOnlyList<FieldEdit> edits, FieldWho who, string name)
    {
        if (edits.Count == 0)
            return true;
        // Only a cap may refuse here: every value was checked on its own above, so a rule refusal is a planning bug.
        if (edits.Any(e => e.Value is not null && FieldRules.Validate(e.Name, e.Value) is not null))
            throw new InvalidOperationException("A planned field edit breaks the field rules.");
        try
        {
            FieldEdits.Apply(before, edits, who, () => Stamp.Zero, name);
            return true;
        }
        catch (TswapException)
        {
            return false;
        }
    }

    private static ExtractItem LeftInPlace(ExtractItem item, string reason) =>
        item with { Judgement = item.Judgement with { Action = ItemAction.LeftInPlace, Reason = reason, CapabilityUrlCause = false } };

    private static ExtractNote Skipped(ExtractItem item, ExtractItem named, string reason = ConsumersSkipped) =>
        new(item.File, item.Line, item.KeyPathText, item.Document, item.Duplicate, reason, null)
        { Code = ConsumersSkipped, Name = named.Name };

    public const string ConsumersSkipped = "consumers-skipped";

    /// <summary>#534: a <see cref="ConsumersSkipped"/> note's reason when the line itself holds a line break (the field is one entry per line).</summary>
    public const string LineBreak = "line-break";

    /// <summary>
    /// D6's line: <c>file:&lt;repo&gt;/&lt;path&gt;#&lt;key path&gt;</c> (the work tree root's folder name and the real path
    /// relative to it), or <c>file:&lt;absolute real path&gt;#&lt;key path&gt;</c> outside a work tree; <c>/</c> on every OS.
    /// </summary>
    internal static string? ConsumerLine(ExtractItem item)
    {
        var entry = item.File.Entry;
        var real = entry.RealPath ?? entry.FullPath;
        var keyPath = string.Concat(item.KeyPathText.Parts.Select(p => p.Text));
        var file = entry.WorkTreeRoot is { } root
            ? Path.GetFileName(root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)) + "/"
              + Path.GetRelativePath(root, real).Replace('\\', '/')
            : real.Replace('\\', '/');
        return $"file:{file}#{keyPath}";
    }
}
