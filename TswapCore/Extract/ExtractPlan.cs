using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecretLocator;
using SecretLocator.Yaml;
using TswapCore.Fields;
using TswapCore.Markers;

namespace TswapCore.Extract;

/// <summary>One conversion: the span's text (never printed) and the inserted marker's offset in the rewritten text.</summary>
public sealed record PlannedEdit(int Start, int End, int MarkerStart, string Marker)
{
    /// <summary>The span's original text (never printed).</summary>
    internal string Removed { get; init; } = "";

    /// <summary>
    /// Brief B5c D4: the text written over the span: B3a's placeholder and marker comment, or for an env edit the kept
    /// closing quote and flow indicators and the marker comment. Read only by the YAML verification
    /// (<see cref="Verify"/>: UndoGivesOriginal and SameStructure); a JSON edit never reads it, so its YAML default is
    /// unused there (VerifyJson checks JSON edits by their own text).
    /// </summary>
    internal string Inserted { get; init; } = "\"\"  # tswap: " + Marker;

    /// <summary>Brief B5c D4: the converted scalar's start (an env edit's span starts after the entry's '=').</summary>
    internal int ScalarStart { get; init; } = Start;

    /// <summary>Brief B5c D4: an env edit (the value part of a Compose list entry replaced by an env marker).</summary>
    internal bool IsEnv { get; init; }

    /// <summary>D11: the line breaks the span held (a collapsed multi-line scalar), which a real run's later lines lose.</summary>
    public int BreaksRemoved => Removed.Count(c => c == '\n') + Removed.Replace("\r\n", "\n").Count(c => c == '\r');

    public override string ToString() => $"PlannedEdit([{Start},{End}) marker at {MarkerStart})";
}

/// <summary>A file's rewrite. ToString prints the path's kind and counts only.</summary>
public sealed record PlannedRewrite(ScannedFile File, string Rewritten, IReadOnlyList<PlannedEdit> Edits)
{
    /// <summary>The converted items of this file, in file order (one per edit).</summary>
    internal IReadOnlyList<ExtractItem> Items { get; init; } = [];

    public override string ToString() => $"PlannedRewrite({Edits.Count} edits, {Rewritten.Length} characters)";
}

/// <summary>
/// Brief B3a (#171), D7 and D9's verification: the markers and edits of each YAML file with a converted item, the
/// bounded trial fill, and checks (a)-(c). Brief B4b (#171), D2-D6: the same for each read JSON file, over its
/// <see cref="InputEntry.JsonText"/> (placeholders over whole tokens, verification (a) by bytes). Keeps no exception text.
/// </summary>
public static class ExtractPlan
{
    /// <summary>D9: a plan that didn't verify (a tswap bug); the path is terminal-safe.</summary>
    public static string VerifyFailed(string displayPath) => VerifyFailedText(OutputRedaction.Path(displayPath));

    /// <summary>D9's text for a rendered display path (already terminal-safe, a path: T72b's exempt class).</summary>
    public static string VerifyFailedText(RedactedText displayPath) => string.Format(VerifyFailedFormat, displayPath.Text);

    /// <summary>D9's text with <c>{0}</c> for the path.</summary>
    public const string VerifyFailedFormat =
        "extract's plan for {0} didn't verify, so nothing was written (a tswap bug). Please report it " +
        "at https://github.com/stevedcc/TokenSwap/issues without the file: it holds secrets.";

    /// <summary>D7.1 (MiMo r4 F2): the sentence of a candidate left in place because its file would be too long.</summary>
    public const string TooLongSentence = "Written back with markers, the file would be over 4 MiB, the largest file tswap fills.";

    /// <summary>
    /// Test seam: the trial fill and verification (c), for both formats (null: <see cref="MarkerFill.FillInserted"/> for
    /// YAML, <see cref="JsonMarkerFill.FillInserted"/> for JSON).
    /// </summary>
    internal static Func<string, IReadOnlySet<int>, ISecretLookup, string>? FillForTests;

    /// <summary>Test seam: changes a file's edit list before verification.</summary>
    internal static Action<List<PlannedEdit>>? EditsForTests;

    /// <summary>Test seam: changes a file's rewritten text before verification.</summary>
    internal static Func<string, string>? RewrittenForTests;

    /// <summary>Test seam: the lookup verification (c) fills with.</summary>
    internal static Func<ISecretLookup, ISecretLookup>? LookupForTests;

    private const string Placeholder = "\"\"";
    private const string Gap = "  # tswap: ";

    /// <summary>B4b D2: a JSON placeholder's text up to its tail, opening quote included.</summary>
    private const string JsonPrefix = "\"# tswap: ";

    /// <summary>B4b D2: the JSON placeholder of a marker tail: <c>"# tswap: &lt;tail&gt;"</c>.</summary>
    private static string JsonPlaceholder(string marker) => JsonPrefix + marker + "\"";

    /// <summary>
    /// B4b D2 (defence in depth): true only for <c>"# tswap: </c> (opening quote included), then one or more of
    /// <c>[:A-Za-z0-9_-]</c>, then <c>"</c>: a placeholder that needs no JSON escaping.
    /// </summary>
    internal static bool IsJsonPlaceholder(string placeholder)
    {
        if (placeholder.Length < JsonPrefix.Length + 2 || !placeholder.StartsWith(JsonPrefix, StringComparison.Ordinal) || placeholder[^1] != '"')
            return false;
        foreach (var c in placeholder.AsSpan(JsonPrefix.Length, placeholder.Length - JsonPrefix.Length - 1))
            if (!(char.IsAsciiLetterOrDigit(c) || c is ':' or '_' or '-'))
                return false;
        return true;
    }

    /// <summary>
    /// The marker of a converted item (D7): its name, <c>previous</c> for a previous reuse, and its words: a YAML item's by
    /// its style; a JSON item's by its token type (B4b D2: <c>json</c> for a string, <c>json:plain</c> for a number).
    /// </summary>
    internal static string MarkerOf(ExtractItem item) =>
        MarkerSyntax.Format(item.SecretName!, item.Previous ? "previous" : null, item.Scalar!.JsonType switch
        {
            // Brief B5c D4: a split env entry's marker is env, whatever the entry's quoting.
            null when item.Scalar.Env is not null => ["env"],
            null => item.Scalar.Style switch
            {
                ScannedStyle.Plain => ["plain"],
                ScannedStyle.SingleQuoted => ["single"],
                _ => [],
            },
            JsonTokenType.String => ["json"],
            JsonTokenType.Number => ["json", "plain"],
            _ => throw new InvalidOperationException("A JSON candidate that is neither a string nor a number."),
        });

    /// <summary>A converted YAML value item, or a converted JSON string or number value item (B4b D6): the plan's candidates.</summary>
    public static bool IsCandidate(ExtractItem item) =>
        item.Action is ItemAction.Converted && item.Source is ItemSource.Value && item.Scalar is not null && item.SecretName is not null
        && (item.File.Entry.Format is InputFormat.Yaml
            || (item.File.Entry.Format is InputFormat.Json && item.Scalar.JsonType is JsonTokenType.String or JsonTokenType.Number));

    /// <summary>
    /// D7 over every read YAML or JSON file with a candidate: the trial (whole first, then each alone, then once more
    /// without the culprits), the culprits left in place (<c>style-not-exact</c>), then D9's verification (B4b D6 for
    /// JSON). <paramref name="items"/> is changed in place for the culprits.
    /// </summary>
    internal static List<PlannedRewrite> Build(List<ExtractItem> items, IReadOnlyList<PlannedRecord> records, IExtractVault vault)
    {
        var lookup = new PlannedLookup(items, records, vault);
        var rewrites = new List<PlannedRewrite>();
        foreach (var group in Enumerable.Range(0, items.Count).Where(i => IsCandidate(items[i])).GroupBy(i => items[i].File.Entry))
        {
            var entry = group.Key;
            var format = entry.Format!.Value;
            var text = format is InputFormat.Json ? entry.JsonText! : entry.YamlText!;
            // B4b D3: a JSON file's byte spans as characters, converted once per file.
            var chars = format is InputFormat.Json ? JsonCharOffsets(text, entry.Result!) : null;
            (string Text, List<PlannedEdit> Edits) Rewrite(IReadOnlyList<ExtractItem> converted) =>
                chars is not null ? RewriteJson(text, converted, chars) : ExtractPlan.Rewrite(text, converted);
            var display = items[group.First()].File.DisplayPath;
            bool Trial(IReadOnlyList<ExtractItem> converted) => ExtractPlan.Trial(Rewrite(converted), format, lookup, display);
            var candidates = group.OrderBy(i => items[i].Scalar!.Start).ToList();

            // 1. Bounded: a rewrite over MarkerFill.MaxLength leaves every candidate in place.
            if (Rewrite(candidates.Select(i => items[i]).ToList()).Text.Length > MarkerFill.MaxLength)
            {
                foreach (var i in candidates)
                    items[i] = StyleNotExact(items[i]) with { TooLong = true };
                continue;
            }
            // 2-4. The trial.
            var culprits = new HashSet<int>();
            if (!Trial(candidates.Select(i => items[i]).ToList()))
            {
                foreach (var i in candidates)
                    if (!Trial([items[i]]))
                        culprits.Add(i);
                if (culprits.Count == 0)
                    throw new TswapException(VerifyFailedText(display));
                var kept = candidates.Where(i => !culprits.Contains(i)).Select(i => items[i]).ToList();
                if (kept.Count > 0 && !Trial(kept))
                    throw new TswapException(VerifyFailedText(display));
            }
            foreach (var i in culprits)
                items[i] = StyleNotExact(items[i]);
            var left = candidates.Where(i => !culprits.Contains(i)).ToList();
            if (left.Count == 0)
                continue;
            var plan = Rewrite(left.Select(i => items[i]).ToList());
            var edits = plan.Edits.ToList();
            EditsForTests?.Invoke(edits);
            var rewritten = RewrittenForTests?.Invoke(plan.Text) ?? plan.Text;
            var verifyLookup = LookupForTests?.Invoke(lookup) ?? lookup;
            if (!(format is InputFormat.Json ? VerifyJson(entry.Digest, text, rewritten, edits, verifyLookup) : Verify(text, rewritten, edits, verifyLookup)))
                throw new TswapException(VerifyFailedText(display));
            rewrites.Add(new PlannedRewrite(items[left[0]].File, rewritten, edits) { Items = [.. left.Select(i => items[i])] });
        }
        return rewrites;
    }

    private static ExtractItem StyleNotExact(ExtractItem item) =>
        item with { Judgement = item.Judgement with { Action = ItemAction.LeftInPlace, Reason = ItemReasons.StyleNotExact, CapabilityUrlCause = false } };

    /// <summary>The rewrite with <paramref name="converted"/>'s edits (file order), and each edit with its marker's offset.</summary>
    internal static (string Text, List<PlannedEdit> Edits) Rewrite(string text, IReadOnlyList<ExtractItem> converted)
    {
        var builder = new System.Text.StringBuilder(text.Length + converted.Count * 48);
        var edits = new List<PlannedEdit>();
        var from = 0;
        foreach (var item in converted.OrderBy(i => i.Scalar!.Start))
        {
            if (item.Scalar!.Env is { } env)
            {
                // Brief B5c D4: [ValueStart, InsertAt) becomes the kept closing quote and flow indicators, then the marker.
                var insertAt = env.InsertAt ?? throw new InvalidOperationException("A converted env entry that can't be rewritten.");
                var envMarker = MarkerOf(item);
                builder.Append(text, from, env.ValueStart - from);
                var kept = text[env.ValueEnd..insertAt];
                builder.Append(kept);
                var envMarkerStart = builder.Length + 2;
                builder.Append(Gap).Append(envMarker);
                edits.Add(new PlannedEdit(env.ValueStart, insertAt, envMarkerStart, envMarker)
                {
                    Removed = text[env.ValueStart..insertAt],
                    Inserted = kept + Gap + envMarker,
                    ScalarStart = item.Scalar.Start,
                    IsEnv = true,
                });
                from = insertAt;
                continue;
            }
            var (start, end) = (item.Scalar.Start, item.Scalar.End);
            builder.Append(text, from, start - from);
            var marker = MarkerOf(item);
            builder.Append(Placeholder);
            var markerStart = builder.Length + 2;
            builder.Append(Gap).Append(marker);
            edits.Add(new PlannedEdit(start, end, markerStart, marker) { Removed = text[start..end] });
            from = end;
        }
        builder.Append(text, from, text.Length - from);
        return (builder.ToString(), edits);
    }

    /// <summary>
    /// B4b D6: the rewrite of a JSON text with <paramref name="converted"/>'s edits (file order): each token's character
    /// span (<paramref name="chars"/> maps the reader's byte offsets) replaced by its placeholder, nothing inserted
    /// anywhere else; each edit's <see cref="PlannedEdit.MarkerStart"/> is its placeholder's opening quote.
    /// </summary>
    internal static (string Text, List<PlannedEdit> Edits) RewriteJson(string text, IReadOnlyList<ExtractItem> converted, IReadOnlyDictionary<int, int> chars)
    {
        var builder = new StringBuilder(text.Length + converted.Count * 48);
        var edits = new List<PlannedEdit>();
        var from = 0;
        foreach (var item in converted.OrderBy(i => i.Scalar!.Start))
        {
            var (start, end) = (chars[item.Scalar!.Start], chars[item.Scalar.End]);
            builder.Append(text, from, start - from);
            var marker = MarkerOf(item);
            var markerStart = builder.Length;
            builder.Append(JsonPlaceholder(marker));
            edits.Add(new PlannedEdit(start, end, markerStart, marker) { Removed = text[start..end] });
            from = end;
        }
        builder.Append(text, from, text.Length - from);
        return (builder.ToString(), edits);
    }

    /// <summary>
    /// B4b D3: every scalar's and comment's byte offset (a JSON read's <c>Start</c> and <c>End</c>, BOM included) as a
    /// character offset of <paramref name="text"/>, through B4a's <see cref="Utf8Offsets.ToChars"/>, once per file.
    /// </summary>
    internal static Dictionary<int, int> JsonCharOffsets(string text, ReadResult read)
    {
        var offsets = read.Scalars.SelectMany(s => new[] { s.Start, s.End })
            .Concat(read.Comments.SelectMany(c => new[] { c.Start, c.End }))
            .Distinct().Order().ToList();
        var chars = Utf8Offsets.ToChars(text, offsets);
        var map = new Dictionary<int, int>(offsets.Count);
        for (var i = 0; i < offsets.Count; i++)
            map[offsets[i]] = chars[i];
        return map;
    }

    /// <summary>The fill: the seam when set (both formats), else the format's restricted fill (B4b D4).</summary>
    private static string Fill(string text, IReadOnlySet<int> starts, ISecretLookup lookup, InputFormat format) =>
        FillForTests is { } seam ? seam(text, starts, lookup)
        : format is InputFormat.Json ? JsonMarkerFill.FillInserted(text, starts, lookup)
        : MarkerFill.FillInserted(text, starts, lookup);

    /// <summary>One trial fill: true when it passes, false on a style refusal; anything else is <c>VerifyFailed</c>.</summary>
    private static bool Trial((string Text, List<PlannedEdit> Edits) rewrite, InputFormat format, ISecretLookup lookup, RedactedText display)
    {
        var (rewritten, edits) = rewrite;
        try
        {
            Fill(rewritten, edits.Select(e => e.MarkerStart).ToHashSet(), lookup, format);
            return true;
        }
        catch (MarkerStyleException)
        {
            return false;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // GLM I2: a refusal other than a style one is a planning bug, never a quoting problem. No text is kept.
            throw new TswapException(VerifyFailedText(display));
        }
    }

    // ------------------------------------------------------------------ D9's verification

    /// <summary>D9 (a)-(c); false on any failure (a reader or fill exception included).</summary>
    internal static bool Verify(string original, string rewritten, IReadOnlyList<PlannedEdit> edits, ISecretLookup lookup)
    {
        try
        {
            return UndoGivesOriginal(original, rewritten, edits) && SameStructure(original, rewritten, edits)
                && FillGivesOriginal(original, rewritten, edits, lookup);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>(a): the markers removed and the spans put back give the original, character for character.</summary>
    private static bool UndoGivesOriginal(string original, string rewritten, IReadOnlyList<PlannedEdit> edits)
    {
        var builder = new System.Text.StringBuilder(original.Length);
        var from = 0;
        foreach (var e in edits.OrderBy(e => e.MarkerStart))
        {
            // Brief B5c D4 (a): the inserted text starts where its '#' sits less the text before it.
            var inserted = e.Inserted;
            var at = e.MarkerStart - inserted.IndexOf('#');
            if (at < from || at + inserted.Length > rewritten.Length || string.CompareOrdinal(rewritten, at, inserted, 0, inserted.Length) != 0)
                return false;
            builder.Append(rewritten, from, at - from).Append(e.Removed);
            from = at + inserted.Length;
        }
        builder.Append(rewritten, from, rewritten.Length - from);
        return string.Equals(builder.ToString(), original, StringComparison.Ordinal);
    }

    private static bool IsBreak(char c) => c is '\n' or '\r';

    private static int LineStart(string text, int index)
    {
        while (index > 0 && !IsBreak(text[index - 1]))
            index--;
        return index;
    }

    private static int LineEnd(string text, int index)
    {
        while (index < text.Length && !IsBreak(text[index]))
            index++;
        return index;
    }

    /// <summary>(b): the scalars pair one to one; edited lines are exactly as planned; other comments are unchanged.</summary>
    internal static bool SameStructure(string original, string rewritten, IReadOnlyList<PlannedEdit> edits)
    {
        var before = YamlScalarReader.Read(original);
        var after = YamlScalarReader.Read(rewritten);
        if (before.Failure is not null || after.Failure is not null || before.Scalars.Count != after.Scalars.Count)
            return false;
        var converted = edits.ToDictionary(e => e.ScalarStart);
        for (var i = 0; i < before.Scalars.Count; i++)
        {
            var (b, a) = (before.Scalars[i], after.Scalars[i]);
            if (b.Document != a.Document || KeyPathText.Canonical(b.Path) != KeyPathText.Canonical(a.Path)
                || !SameSegments(b.Path, a.Path) || b.IsKey != a.IsKey || b.Position != a.Position || b.Tag != a.Tag
                || b.Anchor != a.Anchor || b.DuplicateKey != a.DuplicateKey)
                return false;
            if (converted.TryGetValue(b.Start, out var edit) && !b.IsKey)
            {
                // Brief B5c D4 (b): an env entry keeps its name and '=' and its own style.
                if (edit.IsEnv)
                {
                    if (b.Value is not { } whole || whole.IndexOf('=') < 0 || a.Value != whole[..(whole.IndexOf('=') + 1)] || a.Style != b.Style)
                        return false;
                }
                else if (a.Value != "" || a.Style is not ScannedStyle.DoubleQuoted)
                {
                    return false;
                }
            }
            else if (b.Value != a.Value || b.Style != a.Style)
            {
                return false;
            }
        }
        // Edited lines, by text; at most one edit per line.
        var editedOriginal = new List<(int Start, int End)>();
        var editedRewritten = new List<(int Start, int End)>();
        var shift = 0;
        foreach (var e in edits.OrderBy(e => e.Start))
        {
            var lineStart = LineStart(original, e.Start);
            var lineEnd = LineEnd(original, Math.Max(e.End, e.Start));
            if (editedOriginal.Any(r => r.End >= lineStart))
                return false;
            var expected = original[lineStart..e.Start] + e.Inserted + original[e.End..lineEnd];
            var rewrittenStart = lineStart + shift;
            if (rewrittenStart + expected.Length > rewritten.Length
                || string.CompareOrdinal(rewritten, rewrittenStart, expected, 0, expected.Length) != 0
                || (rewrittenStart + expected.Length < rewritten.Length && !IsBreak(rewritten[rewrittenStart + expected.Length])))
                return false;
            editedOriginal.Add((lineStart, lineEnd));
            editedRewritten.Add((rewrittenStart, rewrittenStart + expected.Length));
            shift += e.Inserted.Length - (e.End - e.Start);
        }
        static bool Outside(int at, List<(int Start, int End)> ranges) => !ranges.Any(r => at >= r.Start && at <= r.End);
        var oldComments = before.Comments.Where(c => Outside(c.Start, editedOriginal)).Select(c => original[c.Start..c.End]).ToList();
        var newComments = after.Comments.Where(c => Outside(c.Start, editedRewritten)).Select(c => rewritten[c.Start..c.End]).ToList();
        return oldComments.SequenceEqual(newComments, StringComparer.Ordinal);
    }

    private static bool SameSegments(KeyPath a, KeyPath b) =>
        a.Segments().Select(s => (s.Index, s.Complex, s.Alias, s.Undecodable, s.Text is null))
            .SequenceEqual(b.Segments().Select(s => (s.Index, s.Complex, s.Alias, s.Undecodable, s.Text is null)));

    /// <summary>(c): the inserted markers filled give the original scalars (value, style, tag, anchor; a plain value's type).</summary>
    private static bool FillGivesOriginal(string original, string rewritten, IReadOnlyList<PlannedEdit> edits, ISecretLookup lookup)
    {
        var filled = Fill(rewritten, edits.Select(e => e.MarkerStart).ToHashSet(), lookup, InputFormat.Yaml);
        var before = YamlScalarReader.Read(original);
        var after = YamlScalarReader.Read(filled);
        if (before.Failure is not null || after.Failure is not null || before.Scalars.Count != after.Scalars.Count)
            return false;
        for (var i = 0; i < before.Scalars.Count; i++)
        {
            var (b, a) = (before.Scalars[i], after.Scalars[i]);
            if (b.Value != a.Value || b.Style != a.Style || b.Tag != a.Tag || b.Anchor != a.Anchor)
                return false;
            if (b.Style is ScannedStyle.Plain && b.Value is { } v && a.Value is { } w && YamlTypes.PlainTypeOf(v) != YamlTypes.PlainTypeOf(w))
                return false;
        }
        return true;
    }

    // ------------------------------------------------------------------ B4b D6's verification for JSON

    /// <summary>
    /// B4b D6 (a)-(c) for a JSON file, each placeholder checked first (D2); false on any failure (a reader or fill
    /// exception included).
    /// </summary>
    internal static bool VerifyJson(ReadDigest? digest, string original, string rewritten, IReadOnlyList<PlannedEdit> edits, ISecretLookup lookup)
    {
        try
        {
            return edits.All(e => IsJsonPlaceholder(JsonPlaceholder(e.Marker)))
                && JsonUndoGivesBytes(digest, rewritten, edits) && JsonSameStructure(original, rewritten, edits)
                && JsonFillGivesOriginal(original, rewritten, edits, lookup);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>
    /// (a) by bytes: each placeholder, found at its <see cref="PlannedEdit.MarkerStart"/>, replaced by the span it took;
    /// the undone text's UTF-8 bytes have the length and SHA-256 of the bytes read. The array is zeroed.
    /// </summary>
    private static bool JsonUndoGivesBytes(ReadDigest? digest, string rewritten, IReadOnlyList<PlannedEdit> edits)
    {
        if (digest is null)
            return false;
        var builder = new StringBuilder(rewritten.Length);
        var from = 0;
        foreach (var e in edits.OrderBy(e => e.MarkerStart))
        {
            var placeholder = JsonPlaceholder(e.Marker);
            var at = e.MarkerStart;
            if (at < from || at + placeholder.Length > rewritten.Length || string.CompareOrdinal(rewritten, at, placeholder, 0, placeholder.Length) != 0)
                return false;
            builder.Append(rewritten, from, at - from).Append(e.Removed);
            from = at + placeholder.Length;
        }
        builder.Append(rewritten, from, rewritten.Length - from);
        var bytes = Encoding.UTF8.GetBytes(builder.ToString());
        try
        {
            return new ReadDigest(bytes.Length, SHA256.HashData(bytes)).SameAs(digest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>The one zeroing read of (b) and (c): the text's UTF-8 bytes, read, and zeroed in a finally.</summary>
    private static ReadResult ReadJson(string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        try
        {
            return JsonScalarReader.Read(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// (b): the scalars pair one to one (document, path by segments, key flag, duplicate flag); every unconverted one keeps
    /// its type and value; every converted one is a string holding its marker; the comments pair with equal text.
    /// </summary>
    private static bool JsonSameStructure(string original, string rewritten, IReadOnlyList<PlannedEdit> edits)
    {
        var before = ReadJson(original);
        var after = ReadJson(rewritten);
        if (before.Failure is not null || after.Failure is not null || before.Scalars.Count != after.Scalars.Count
            || before.Comments.Count != after.Comments.Count)
            return false;
        var chars = JsonCharOffsets(original, before);
        var markers = edits.ToDictionary(e => (e.Start, e.End), e => e.Marker);
        var matched = 0;
        for (var i = 0; i < before.Scalars.Count; i++)
        {
            var (b, a) = (before.Scalars[i], after.Scalars[i]);
            if (b.Document != a.Document || !b.Path.Segments().SequenceEqual(a.Path.Segments()) || b.IsKey != a.IsKey
                || b.DuplicateKey != a.DuplicateKey)
                return false;
            if (!b.IsKey && markers.TryGetValue((chars[b.Start], chars[b.End]), out var marker))
            {
                if (a.JsonType is not JsonTokenType.String || !string.Equals(a.Value, "# tswap: " + marker, StringComparison.Ordinal))
                    return false;
                matched++;
            }
            else if (a.JsonType != b.JsonType || !string.Equals(a.Value, b.Value, StringComparison.Ordinal))
            {
                return false;
            }
        }
        if (matched != edits.Count)
            return false;
        for (var i = 0; i < before.Comments.Count; i++)
            if (!string.Equals(before.Comments[i].Text, after.Comments[i].Text, StringComparison.Ordinal))
                return false;
        return true;
    }

    /// <summary>(c): the placeholders filled give the original scalars (type and value; a number's token text).</summary>
    private static bool JsonFillGivesOriginal(string original, string rewritten, IReadOnlyList<PlannedEdit> edits, ISecretLookup lookup)
    {
        var filled = Fill(rewritten, edits.Select(e => e.MarkerStart).ToHashSet(), lookup, InputFormat.Json);
        var before = ReadJson(original);
        var after = ReadJson(filled);
        if (before.Failure is not null || after.Failure is not null || before.Scalars.Count != after.Scalars.Count)
            return false;
        for (var i = 0; i < before.Scalars.Count; i++)
            if (before.Scalars[i].JsonType != after.Scalars[i].JsonType
                || !string.Equals(before.Scalars[i].Value, after.Scalars[i].Value, StringComparison.Ordinal))
                return false;
        return true;
    }

    // ------------------------------------------------------------------ the planned lookup

    /// <summary>
    /// D7: the values this plan writes markers for, by token (<c>NAME</c>, <c>NAME:previous</c> for a previous reuse), and
    /// the plain-type each record will hold after this run. Never burned; nothing unreadable.
    /// </summary>
    internal sealed class PlannedLookup : ISecretLookup
    {
        private readonly Dictionary<string, string> _tokens = new(StringComparer.Ordinal);
        private readonly HashSet<string> _previous = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string?> _plainTypes = new(StringComparer.Ordinal);

        public PlannedLookup(IReadOnlyList<ExtractItem> items, IReadOnlyList<PlannedRecord> records, IExtractVault vault)
        {
            foreach (var item in items.Where(i => i.SecretName is not null && i.StoredValue is not null && ExtractFields.Carries(i)))
            {
                var token = item.Previous ? item.SecretName + ":previous" : item.SecretName!;
                _tokens.TryAdd(token, item.StoredValue!);
                if (item.Previous)
                    _previous.Add(item.SecretName!);
            }
            foreach (var record in records)
            {
                var edit = record.Edits.FirstOrDefault(e => e.Name == FieldRules.PlainTypeField)?.Value;
                var existing = record.IsNew ? null : vault.Fields(record.Name)?.Get(FieldRules.PlainTypeField) is { Deleted: false, Value: { } v } ? v : null;
                _plainTypes[record.Name] = edit ?? existing;
            }
        }

        public bool Contains(string name) => _plainTypes.ContainsKey(name);

        public bool HasPreviousValue(string name) => _previous.Contains(name);

        public bool IsBurnedToken(string token) => false;

        public string ResolveToken(string token, string? where = null) =>
            _tokens.TryGetValue(token, out var value) ? value : throw new TswapException($"Secret '{token}' not found{where}");

        public void ThrowIfUnreadable(string name)
        {
        }

        public string? FieldValue(string name, string field) =>
            field == FieldRules.PlainTypeField && _plainTypes.TryGetValue(name, out var type) ? type : null;

        public override string ToString() => $"PlannedLookup({_tokens.Count} tokens)";
    }
}
