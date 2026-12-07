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

    public override string ToString() => $"ExtractRequest({Paths.Count} paths)";
}

/// <summary>An input of the report: its entry, rendered display path and D11's status.</summary>
public sealed record ScannedFile(InputEntry Entry, RedactedText DisplayPath, string Status)
{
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

    /// <summary><c>new</c> or <c>run</c> for a stored item.</summary>
    public string? Reused { get; internal set; }

    /// <summary>
    /// The advice's <c>&lt;k&gt;</c>, rendered for the file's format (YAML as written or double-quoted, JSON a JSON string),
    /// or null for the move-it-out advice.
    /// </summary>
    public RedactedText? AdviceKey { get; internal set; }

    public ItemAction Action => Judgement.Action;

    public string? Reason => Judgement.Reason;

    public bool Stored => Source is ItemSource.Key || Judgement.Stored;

    public override string ToString() => $"ExtractItem({Source}, line {Line} column {Column}, {Judgement})";
}

/// <summary>An <c>attach-refused</c> note (D10; Task 7).</summary>
public sealed record ExtractNote(ScannedFile File, int? Line, RedactedText KeyPathText, int Document, int Duplicate, string Reason,
    RedactedText? Location)
{
    public override string ToString() => $"ExtractNote({Reason})";
}

/// <summary>A possible setting (D10; Task 7).</summary>
public sealed record ExtractSuggestion(ExtractItem Item, string Shape, RedactedText LocationKey, string? Rule, RedactedText? RuleEntry,
    string? RuleNote)
{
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
    public override string ToString() => $"ExtractScanResult({Files.Count} files, {Items.Count} items)";
}

/// <summary>
/// Brief T72b (#171): the dry run's scan, which B3 consumes. Loads the operator file (D8, D9), finds and reads the inputs
/// (D2), loads each work tree's repository file at its first file, judges every scalar, key and comment (D3-D6), builds
/// the run's output rule (D7), and names the stored items. Writes nothing; nothing here prints.
/// </summary>
public static class ExtractScan
{
    public static ExtractScanResult Run(ExtractRequest request)
    {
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
        var s = new List<string>();
        var n = new List<string>();
        var raw = new List<RawItem>();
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
            JudgeFile(entry, fileRules, s, n, raw);
        }

        var redaction = new OutputRedaction(s, n);
        var files = new List<ScannedFile>();
        var byEntry = new Dictionary<InputEntry, ScannedFile>();
        foreach (var entry in collected.Entries)
        {
            var converted = raw.Any(r => r.Entry == entry && r.Judgement.Action is ItemAction.Converted);
            var file = new ScannedFile(entry, OutputRedaction.Path(entry.DisplayPath),
                !entry.Read ? "not-read" : converted ? "converted" : "unchanged");
            files.Add(file);
            byEntry[entry] = file;
        }

        var items = new List<ExtractItem>();
        var names = new Dictionary<string, RedactedText>(StringComparer.Ordinal);
        var taken = new HashSet<string>(StringComparer.Ordinal);
        foreach (var r in raw)
        {
            var file = byEntry[r.Entry];
            var item = new ExtractItem(file, r.Source, r.Line, r.Column, r.Path,
                r.Source is ItemSource.Comment ? OutputRedaction.Generated("(comment)") : redaction.KeyPath(r.Path, keyItem: r.Source is ItemSource.Key),
                r.Document, r.Duplicate, r.Judgement) { Value = r.Value, Scalar = r.Scalar };
            if (item.Stored && r.Value is { } value)
            {
                if (names.TryGetValue(value, out var reused))
                {
                    item.Name = reused;
                    item.Reused = "run";
                }
                else
                {
                    var prefix = ExtractNaming.Part(ExtractNaming.PrefixSource(request.Prefix, r.Entry.RealPath ?? r.Entry.FullPath));
                    var keyParts = r.Source is ItemSource.Key
                        ? redaction.NameParts(r.Path.Append(new KeySegment(null, null, Undecodable: true)))
                        : redaction.NameParts(r.Path);
                    RedactedText name;
                    var collision = 1;
                    do
                        name = ExtractNaming.Name(prefix, r.Document, keyParts, collision++);
                    while (!taken.Add(Plain(name)));
                    names[value] = name;
                    item.Name = name;
                    item.Reused = "new";
                }
                item.AdviceKey = Advice(redaction, r);
            }
            items.Add(item);
        }
        var git = items.Any(i => i.Stored && i.File.Entry.WorkTreeRoot is not null);
        var settings = SettingShapes.Run(items, redaction, operatorRules, DetectionRulesFile.Current.Platform, files);
        return new ExtractScanResult(operatorRules, rules, files, items, settings.Notes, settings.Suggestions, settings.WouldAttach,
            collected.OtherFilesNotRead, git, redaction);
    }

    /// <summary>A name's text without test marks (collisions compare rendered names).</summary>
    private static string Plain(RedactedText text) => string.Concat(text.Parts.Select(p => p.Text));

    private sealed record RawItem(InputEntry Entry, ItemSource Source, int Line, int Column, KeyPath Path, int Document, int Duplicate,
        Judgement Judgement, string? Value, ScannedScalar? Scalar, int Start);

    /// <summary>Judges one read file's scalars, keys and comments, and collects the run's S and N members.</summary>
    private static void JudgeFile(InputEntry entry, DetectionRules rules, List<string> s, List<string> n, List<RawItem> raw)
    {
        var result = entry.Result!;
        var secrets = Detection.SecretDocuments(result);
        var counts = new Dictionary<(int, string), int>();
        var fileItems = new List<RawItem>();
        foreach (var scalar in result.Scalars)
        {
            var key = (scalar.Document, KeyPathText.Canonical(scalar.Path) + (scalar.IsKey ? ".[key]" : ""));
            var duplicate = counts[key] = counts.GetValueOrDefault(key) + 1;
            if (scalar.IsKey)
            {
                var judged = Detection.JudgeKey(scalar, rules);
                if (judged.Hits is not RuleHits.None && scalar.Value is { Length: > 0 } text)
                    s.Add(text);
                if (judged.IsItem)
                    fileItems.Add(new(entry, ItemSource.Key, scalar.Line, scalar.Column, scalar.Path, scalar.Document, duplicate, judged,
                        scalar.Value, scalar, scalar.Start));
                continue;
            }
            var context = new ScalarContext(entry.Format!.Value, secrets.Contains(scalar.Document), entry.YamlText);
            var judgement = Detection.Judge(scalar, context, rules);
            if (scalar.Value is { Length: > 0 } value)
            {
                if (judgement.Hits is not RuleHits.None)
                {
                    s.Add(value);
                    foreach (var copy in ValueShapes.Copies(value).Skip(1))
                        if (copy.Text != value && copy.Text.Length > 0)
                            s.Add(copy.Text);
                    if (judgement.Hits.HasFlag(RuleHits.Kubernetes) && Detection.IsKubernetesDataPath(scalar.Path, out var underData) && underData
                        && StrictBase64Utf8(value) is { Length: > 0 } decoded)
                        s.Add(decoded);
                }
                else
                {
                    n.Add(value);
                }
            }
            if (judgement.IsItem)
                fileItems.Add(new(entry, ItemSource.Value, scalar.Line, scalar.Column, scalar.Path, scalar.Document, duplicate, judgement,
                    scalar.Value, scalar, scalar.Start));
        }
        foreach (var comment in result.Comments)
        {
            var judged = Detection.JudgeComment(comment, rules);
            if (!judged.Suspicious)
                continue;
            s.AddRange(judged.MatchTexts);
            fileItems.Add(new(entry, ItemSource.Comment, comment.Line, comment.Column, KeyPath.Root, 0, 0,
                new Judgement(RuleHits.V, TableRow.None, TableCell.Suspicious, ItemAction.Suspicious, null, false), null, null, comment.Start));
        }
        raw.AddRange(fileItems.OrderBy(i => i.Line).ThenBy(i => i.Column));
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
    /// root, a key outside printable ASCII, or one D7's output rule matches.
    /// </summary>
    private static RedactedText? Advice(OutputRedaction redaction, RawItem r)
    {
        if (r.Source is not ItemSource.Value || r.Judgement.Reason is ItemReasons.K8sData or ItemReasons.Key)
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
