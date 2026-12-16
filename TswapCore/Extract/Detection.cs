using System.Text;

namespace TswapCore.Extract;

/// <summary>The rules that hit one value scalar (D6's table columns).</summary>
[Flags]
public enum RuleHits
{
    None = 0,
    K = 1,
    V = 2,
    Kubernetes = 4,
    /// <summary>Rule C, trigger 1 or 2.</summary>
    CapabilityUrl = 8,
    /// <summary>Rule C, trigger 3 only.</summary>
    CapabilityWord = 16,
    /// <summary>D5's fallback (not a C hit).</summary>
    Fallback = 32,
    Entropy = 64,
    /// <summary>Brief B3a (#171), D4: the whole value is a stored (current or previous) value or one this run stores.</summary>
    F = 128,
    /// <summary>Brief B5d (#557), decision 4: the user chose to store it (<c>--convert</c> by full location).</summary>
    Chosen = 256,
}

/// <summary>D6's table rows.</summary>
public enum TableRow { ValueExclusion, OperatorExclusion, BuiltInExclusion, None }

/// <summary>A table cell, weakest first.</summary>
public enum TableCell { Silent, Suspicious, ExcludedShape, Converted }

/// <summary>What the dry run reports for a scalar.</summary>
/// <remarks>
/// Brief B3b (#171), D3: <see cref="Attached"/> is a real run's setting kept in place as a field (never a dry run's).
/// Brief B5b (#557), item 1: <see cref="Setting"/> is a value kept in place because it is a setting: an item, never stored,
/// and in no summary count.
/// </remarks>
public enum ItemAction { None, Suspicious, LeftInPlace, Converted, Attached, Setting }

/// <summary>Brief B5g (#557), item 0: the K-only silencers, by their stable names (<c>--json</c>'s <c>silencedBy</c>).</summary>
public static class Silencers
{
    public const string Placeholder = "placeholder";
    public const string ConfigurationWord = "configuration-word";
    public const string Count = "count";
    public const string Template = "template";
    public const string Duration = "duration";
    public const string QuotedBoolean = "quoted-boolean";
    public const string Reference = "reference";
}

/// <summary>D6's reasons for an item left in place, and D4's <c>key</c>.</summary>
public static class ItemReasons
{
    public const string NotStorable = "not-storable";
    public const string ExcludedShape = "excluded-shape";
    public const string K8sData = "k8s-data";
    public const string MarkerText = "marker-text";
    public const string AmbiguousNumber = "ambiguous-number";
    public const string Flow = "flow";
    public const string Position = "position";
    public const string Block = "block";
    public const string Key = "key";

    // Brief B3a (#171), D11's five new reasons.
    public const string StyleNotExact = "style-not-exact";
    public const string TypeConflict = "type-conflict";
    public const string Elsewhere = "elsewhere";
    public const string Changed = "changed";
    public const string WriteFailed = "write-failed";
}

/// <summary>
/// A scalar's judgement. <see cref="ToString"/> prints kinds only. <see cref="Stored"/>: the item would be stored (B3):
/// converted, or left in place for any reason but <c>not-storable</c>.
/// </summary>
public sealed record Judgement(RuleHits Hits, TableRow Row, TableCell Cell, ItemAction Action, string? Reason, bool CapabilityUrlCause)
{
    public static Judgement Nothing { get; } = new(RuleHits.None, TableRow.None, TableCell.Silent, ItemAction.None, null, false);

    public bool Stored => Action is ItemAction.Converted || (Action is ItemAction.LeftInPlace && Reason != ItemReasons.NotStorable);

    public bool IsItem => Action is not ItemAction.None;

    /// <summary>
    /// Brief B5b (#557), item 1: for a <see cref="ItemAction.Setting"/> judgement, the judgement the scalar would have had
    /// without the setting rule (what a demotion restores); null for every other judgement.
    /// </summary>
    public Judgement? StoredOutcome { get; init; }

    /// <summary>
    /// Brief B5g (#557), item 0: for a K hit a K-only silencer silenced (a judgement with no hits and no item), which
    /// silencer it was (<see cref="Silencers"/>); null for every other judgement. Explanation only: nothing decides by it.
    /// </summary>
    public string? Silencer { get; init; }

    public override string ToString() =>
        $"Judgement({Hits}, {Row}, {Cell}, {Action}{(Reason is null ? "" : ", " + Reason)}{(CapabilityUrlCause ? ", capability-url" : "")})";
}

/// <summary>What a scalar's judgement needs beyond the scalar: its file's format, its document's kind and the YAML text.</summary>
public sealed record ScalarContext(InputFormat Format, bool KubernetesSecret, string? YamlText = null)
{
    public override string ToString() => $"ScalarContext({Format}, secret {KubernetesSecret})";
}

/// <summary>A suspicious comment, and its matches (each hit's whole text and secret-bearing part, in the raw text).</summary>
public sealed record CommentJudgement(bool Suspicious, IReadOnlyList<(int Start, int End)> Matches)
{
    /// <summary>
    /// D7's S members from this comment: each match's text in the copy it was found in, and the raw text it was decoded
    /// from (the offset map). Never printed.
    /// </summary>
    public IReadOnlyList<string> MatchTexts { get; init; } = [];

    public override string ToString() => $"CommentJudgement(suspicious {Suspicious}, {Matches.Count} matches)";
}

/// <summary>
/// Brief T72b (#171), D3-D6: judges value scalars, keys and comments. Never keeps or prints a value.
/// </summary>
public static class Detection
{
    /// <summary>D6: the judgement of a value scalar (a key goes to <see cref="JudgeKey"/>); <paramref name="f"/> adds B3a's F hit (D4).</summary>
    public static Judgement Judge(ScannedScalar s, ScalarContext context, DetectionRules rules, bool f = false)
    {
        if (s.IsKey)
            return JudgeKey(s, rules, f);
        var hits = HitsOf(s, context, rules, out var lastKeyWords);
        if (f)
            hits |= RuleHits.F;
        if (hits is RuleHits.None)
            return Judgement.Nothing;
        var row = Exclusions.IsValueExclusion(s) ? TableRow.ValueExclusion
            : Exclusions.IsOperatorKeyExclusion(lastKeyWords, rules.ExcludeKeys) ? TableRow.OperatorExclusion
            : Exclusions.IsBuiltInKeyExclusion(lastKeyWords) ? TableRow.BuiltInExclusion
            : TableRow.None;
        var cell = TableCell.Silent;
        foreach (var hit in Enum.GetValues<RuleHits>())
            if (hit is not RuleHits.None && hits.HasFlag(hit) && CellOf(row, hit) > cell)
                cell = CellOf(row, hit);
        var cause = hits.HasFlag(RuleHits.CapabilityUrl) || hits.HasFlag(RuleHits.CapabilityWord);
        // B3a D4 (GLM M1): a stored or planned value prints no capability-url cause.
        cause = cause && (hits & (RuleHits.K | RuleHits.V | RuleHits.Kubernetes | RuleHits.F)) == 0;
        var (action, reason) = Outcome(s, context, cell, hits);
        var judgement = new Judgement(hits, row, cell, action, reason, cause && action is ItemAction.Converted);
        // Brief B5b (#557), item 1: a K-only value of a setting shape under a setting key is a setting, not stored. Hits
        // None on purpose: its value goes to N (whole-token redaction), not S.
        if (hits == RuleHits.K && row is TableRow.None && IsSettingOutcome(action, reason) && s.Value is { } value
            && SettingShapes.IsSetting(value, s.Path, lastKeyWords))
            return new Judgement(RuleHits.None, TableRow.None, TableCell.Silent, ItemAction.Setting, null, false) { StoredOutcome = judgement };
        // Brief B5b (#557), item 2: a K-only reference to a Secret or a key in one is silent (Hits None: the value goes to N).
        // Brief B5f (#557), item C.2: so is a key-in-a-Secret name.
        if (hits == RuleHits.K && s.Value is { } reference
            && (Exclusions.IsSecretReference(lastKeyWords, reference) || Exclusions.IsKeyInASecretName(lastKeyWords, reference)))
            return Judgement.Nothing with { Silencer = Silencers.Reference };
        // Brief B5b (#557), item 5: K-only placeholders, configuration words and counts are silent (not value exclusions).
        // Brief B5f (#557), item E: so is one whole template action without a literal; items D.1 and D.3: a duration, and a
        // quoted boolean. Brief B5g (#557), item 0: the first that holds is recorded (the explanation names it).
        if (hits == RuleHits.K && s.Value is { } word && KOnlySilencer(s, word, lastKeyWords) is { } silencer)
            return Judgement.Nothing with { Silencer = silencer };
        return judgement;
    }

    /// <summary>Brief B5g (#557), item 0: the K-only silencer of B5b item 5 and B5f items D and E that holds first, or null.</summary>
    private static string? KOnlySilencer(ScannedScalar s, string word, IReadOnlyList<string> lastKeyWords) =>
        Exclusions.IsPlaceholder(word) ? Silencers.Placeholder
        : Exclusions.IsConfigurationWord(word) ? Silencers.ConfigurationWord
        : Exclusions.IsCount(s, lastKeyWords) ? Silencers.Count
        : Exclusions.IsWholeAction(word) ? Silencers.Template
        : Exclusions.IsDuration(word) ? Silencers.Duration
        : Exclusions.IsQuotedBoolean(s) ? Silencers.QuotedBoolean
        : null;

    /// <summary>
    /// Brief B5d (#557), decision 4: the judgement of a value the user chose to store (<c>--convert</c> by full location):
    /// a secret, judged as a converted cell is, whatever its row (a key exclusion or a key-only silencer doesn't stop it).
    /// Its hits are every hit it has (<paramref name="current"/>'s, F included) plus <see cref="RuleHits.Chosen"/>, so its
    /// value is an S member (containment, its copies too); the outcome is D6's for a converted cell, so a position that
    /// can't carry a marker leaves it in place with its usual reason.
    /// </summary>
    internal static Judgement Chosen(ScannedScalar s, ScalarContext context, DetectionRules rules, Judgement current)
    {
        var hits = HitsOf(s, context, rules, out var lastKeyWords) | current.Hits | RuleHits.Chosen;
        var row = Exclusions.IsValueExclusion(s) ? TableRow.ValueExclusion
            : Exclusions.IsOperatorKeyExclusion(lastKeyWords, rules.ExcludeKeys) ? TableRow.OperatorExclusion
            : Exclusions.IsBuiltInKeyExclusion(lastKeyWords) ? TableRow.BuiltInExclusion
            : TableRow.None;
        var (action, reason) = Outcome(s, context, TableCell.Converted, hits);
        return new Judgement(hits, row, TableCell.Converted, action, reason, false);
    }

    /// <summary>Brief B5b (#557), item 1: the outcomes a setting replaces: converted, or left in place for its position or style.</summary>
    private static bool IsSettingOutcome(ItemAction action, string? reason) =>
        action is ItemAction.Converted
        || (action is ItemAction.LeftInPlace
            && reason is ItemReasons.Flow or ItemReasons.Position or ItemReasons.Block or ItemReasons.AmbiguousNumber);

    /// <summary>Every rule that hits a value scalar, whatever its row.</summary>
    public static RuleHits HitsOf(ScannedScalar s, ScalarContext context, DetectionRules rules, out IReadOnlyList<string> lastKeyWords)
    {
        var lastKey = KeyWords.LastKey(s.Path);
        lastKeyWords = lastKey is null ? [] : KeyWords.Words(lastKey);
        var hits = RuleHits.None;
        // Brief B5b (#557), item 4: a label entry or a qualified annotation entry gets neither K nor the C fallback.
        var keyed = !IsLabelOrQualifiedAnnotation(s.Path);
        if (keyed && ((lastKey is not null && KeyWords.Hits(lastKeyWords, rules.KeyWords))
            || (s.PairName is { } pair && KeyWords.Hits(KeyWords.Words(pair), rules.KeyWords))))
            hits |= RuleHits.K;
        if (s.Value is { } value)
        {
            // Brief B5b (#557), item 6: a value scalar also gets the base64 PEM view.
            if (ValueShapes.HitsValue(value, rules.ValuePrefixes))
                hits |= RuleHits.V;
            if (ValueShapes.Entropy(value, lastKeyWords))
                hits |= RuleHits.Entropy;
        }
        if (context.KubernetesSecret && IsKubernetesDataPath(s.Path, out _))
            hits |= RuleHits.Kubernetes;
        var c = CapabilityUrls.Judge(s, context, hits.HasFlag(RuleHits.K));
        hits |= keyed ? c : c & ~RuleHits.Fallback;
        return hits;
    }

    /// <summary>
    /// Brief B5b (#557), item 4 (owner decision 2026-12-12): the scalar's own key (the one <see cref="KeyWords.LastKey"/>
    /// returns) sits under a parent key (index segments skipped) whose last word is <c>labels</c>; or whose last word is
    /// <c>annotations</c> and the own key is qualified (a <c>/</c> with a character before and after the first one). A
    /// parent key that is missing, complex, an alias or undecodable never counts.
    /// </summary>
    public static bool IsLabelOrQualifiedAnnotation(KeyPath path)
    {
        var own = path;
        while (own.Segment is { Index: not null })
            own = own.Parent!;
        if (own.Segment is not { } ownSegment)
            return false;
        var parent = own.Parent!;
        while (parent.Segment is { Index: not null })
            parent = parent.Parent!;
        if (parent.Segment is not { Text: { } parentText })
            return false;
        var parentWords = KeyWords.Words(parentText);
        if (parentWords.Count == 0)
            return false;
        if (parentWords[^1] == "labels")
            return true;
        return parentWords[^1] == "annotations" && ownSegment.Text is { } ownText
            && ownText.IndexOf('/') is var slash && slash > 0 && slash < ownText.Length - 1;
    }

    /// <summary>A key path <c>data.&lt;text&gt;</c> or <c>stringData.&lt;text&gt;</c>.</summary>
    public static bool IsKubernetesDataPath(KeyPath path, out bool underData)
    {
        underData = false;
        if (path.Depth != 2 || path.Segment is not { Text: not null } || path.Parent!.Segment is not { Text: { } first })
            return false;
        underData = first == "data";
        return first is "data" or "stringData";
    }

    /// <summary>D6's table: the cell of one hit in one row. B3a's F takes V's column (design, the precedence table).</summary>
    internal static TableCell CellOf(TableRow row, RuleHits hit) => (row, hit) switch
    {
        (TableRow.ValueExclusion, RuleHits.V or RuleHits.F) => TableCell.ExcludedShape,
        (TableRow.ValueExclusion, RuleHits.CapabilityUrl or RuleHits.CapabilityWord) => TableCell.Converted,
        (TableRow.ValueExclusion, _) => TableCell.Silent,
        (TableRow.OperatorExclusion, RuleHits.V or RuleHits.Kubernetes or RuleHits.F) => TableCell.ExcludedShape,
        (TableRow.OperatorExclusion, RuleHits.CapabilityUrl or RuleHits.Entropy) => TableCell.Suspicious,
        (TableRow.OperatorExclusion, _) => TableCell.Silent,
        (TableRow.BuiltInExclusion, RuleHits.K) => TableCell.Silent,
        (TableRow.BuiltInExclusion, RuleHits.V or RuleHits.Kubernetes or RuleHits.F) => TableCell.ExcludedShape,
        (TableRow.BuiltInExclusion, RuleHits.CapabilityUrl or RuleHits.CapabilityWord) => TableCell.Converted,
        (TableRow.BuiltInExclusion, _) => TableCell.Suspicious,
        (TableRow.None, RuleHits.Fallback or RuleHits.Entropy) => TableCell.Suspicious,
        (TableRow.None, _) => TableCell.Converted,
        _ => TableCell.Silent,
    };

    /// <summary>D6's outcomes, in order.</summary>
    private static (ItemAction, string?) Outcome(ScannedScalar s, ScalarContext context, TableCell cell, RuleHits hits)
    {
        if (cell is TableCell.Silent)
            return (ItemAction.None, null);
        if (cell is TableCell.Suspicious)
            return (ItemAction.Suspicious, null);
        if (s.Value is null || s.Value.Length > Validation.MaxIngestedLength)
            return (ItemAction.LeftInPlace, ItemReasons.NotStorable);
        if (cell is TableCell.ExcludedShape)
            return (ItemAction.LeftInPlace, ItemReasons.ExcludedShape);
        if (hits.HasFlag(RuleHits.Kubernetes) && IsKubernetesDataPath(s.Path, out var underData) && underData)
            return (ItemAction.LeftInPlace, ItemReasons.K8sData);
        if (context.Format is InputFormat.Yaml && context.YamlText is { } text && TouchesMarkerText(text, s.Start, s.End))
            return (ItemAction.LeftInPlace, ItemReasons.MarkerText);
        if (context.Format is InputFormat.Yaml && s.Style is ScannedStyle.Plain && PlainScalarTypes.IsLeadingZeroInteger(s.Value))
            return (ItemAction.LeftInPlace, ItemReasons.AmbiguousNumber);
        if (s.Position is ScalarPosition.Flow)
            return (ItemAction.LeftInPlace, ItemReasons.Flow);
        if (s.Position is ScalarPosition.SequenceEntry or ScalarPosition.OwnLine or ScalarPosition.Properties or ScalarPosition.DocumentRoot)
            return (ItemAction.LeftInPlace, ItemReasons.Position);
        if (s.Style is ScannedStyle.Literal or ScannedStyle.Folded)
            return (ItemAction.LeftInPlace, ItemReasons.Block);
        return (ItemAction.Converted, null);
    }

    /// <summary>Marker-shaped text anywhere on a line the span <c>[start, end)</c> touches.</summary>
    internal static bool TouchesMarkerText(string text, int start, int end)
    {
        start = Math.Clamp(start, 0, text.Length);
        end = Math.Clamp(Math.Max(end, start), 0, text.Length);
        var lineStart = start == 0 ? 0 : text.LastIndexOfAny(['\n', '\r'], start - 1) + 1;
        var lineEnd = text.IndexOfAny(['\n', '\r'], end);
        if (lineEnd < 0)
            lineEnd = text.Length;
        return Exclusions.MarkerText.IsMatch(text.AsSpan(lineStart, lineEnd - lineStart));
    }

    /// <summary>
    /// D4, keys (design ruling R2): judged by V and entropy only, and from B3a by F (<paramref name="f"/>: the key's text is a
    /// stored or planned value). A V or F hit is an item left in place (<c>key</c>); an entropy hit is suspicious; an
    /// undecodable key is no item.
    /// </summary>
    public static Judgement JudgeKey(ScannedScalar key, DetectionRules rules, bool f = false)
    {
        if (key.Value is not { } text || text.Length == 0)
            return Judgement.Nothing;
        var v = ValueShapes.Hits(text, rules.ValuePrefixes);
        if (v || f)
            return new Judgement((v ? RuleHits.V : RuleHits.None) | (f ? RuleHits.F : RuleHits.None), TableRow.None, TableCell.ExcludedShape,
                ItemAction.LeftInPlace, ItemReasons.Key, false);
        var parentKey = KeyWords.LastKey(key.Path);
        // Brief B5f (#557), item B: a key whose every digit sits in an allow-listed technical token is no entropy hit.
        if (HasDigitOutsideTechnicalTokens(text) && ValueShapes.Entropy(text, parentKey is null ? [] : KeyWords.Words(parentKey)))
            return new Judgement(RuleHits.Entropy, TableRow.None, TableCell.Suspicious, ItemAction.Suspicious, null, false);
        return Judgement.Nothing;
    }

    /// <summary>
    /// Brief B5f (#557), item B: the technical tokens a camel-case key may hold, longest first, so <c>v1beta1</c> goes
    /// before <c>v1</c>.
    /// </summary>
    public static readonly IReadOnlyList<string> TechnicalTokens = new[]
    {
        "k8s", "k3s", "ipv4", "ipv6", "http2", "http3", "h2c", "oauth2", "sha1", "sha256", "sha384", "sha512", "md5", "utf8", "utf16",
        "x509", "base64", "i18n", "l10n", "e2e", "s3", "ec2", "v1", "v2", "v3", "v4", "v1beta1", "v1alpha1", "v2beta1", "v2beta2", "p2p",
        "b2b", "0x", "2fa", "mfa2",
    }.OrderByDescending(t => t.Length).ToArray();

    /// <summary>
    /// Brief B5f (#557), item B: whether a digit is left in the key once every case-insensitive occurrence of a technical
    /// token is removed (only entropy's digit test reads the shortened text).
    /// </summary>
    internal static bool HasDigitOutsideTechnicalTokens(string key)
    {
        var shortened = key;
        foreach (var token in TechnicalTokens)
            shortened = shortened.Replace(token, "", StringComparison.OrdinalIgnoreCase);
        return shortened.EnumerateRunes().Any(Rune.IsDigit);
    }

    /// <summary>
    /// Brief B5b (#557), item 8: the judgements of a file's comments, in order. For JSON(C) (<paramref name="yamlText"/>
    /// null) each is <see cref="JudgeComment"/>'s. In YAML an own-line comment whose only matches are a PEM private-key
    /// header is suspicious only if its block (own-line comments on consecutive lines) holds a body line; every other
    /// judgement is <see cref="JudgeComment"/>'s.
    /// </summary>
    public static IReadOnlyList<CommentJudgement> JudgeComments(IReadOnlyList<ScannedComment> comments, string? yamlText, DetectionRules rules)
    {
        var judged = comments.Select(c => JudgeComment(c, rules)).ToList();
        if (yamlText is null)
            return judged;
        var ownLine = comments.Select(c => IsOwnLine(c, yamlText)).ToList();
        for (var i = 0; i < comments.Count; i++)
        {
            if (!judged[i].Suspicious || !ownLine[i] || !OnlyAPemHeader(comments[i], rules))
                continue;
            var first = i;
            while (first > 0 && ownLine[first - 1] && comments[first - 1].Line == comments[first].Line - 1)
                first--;
            var last = i;
            while (last + 1 < comments.Count && ownLine[last + 1] && comments[last + 1].Line == comments[last].Line + 1)
                last++;
            var body = false;
            for (var j = first; j <= last && !body; j++)
                body = IsBodyLine(comments[j]);
            if (!body)
                judged[i] = new CommentJudgement(false, []) { MatchTexts = [] };
        }
        return judged;
    }

    /// <summary>Every character from the comment's line start to the comment is a space or a tab (a BOM at index 0 skipped).</summary>
    private static bool IsOwnLine(ScannedComment comment, string yamlText)
    {
        var start = comment.Start > 0 ? yamlText.LastIndexOfAny(['\n', '\r'], comment.Start - 1) + 1 : 0;
        if (start == 0 && yamlText.Length > 0 && yamlText[0] == '\uFEFF')
            start = 1;
        for (var k = start; k < comment.Start; k++)
            if (yamlText[k] is not (' ' or '\t'))
                return false;
        return true;
    }

    private static readonly System.Text.RegularExpressions.Regex BodyLine = new(@"\A[A-Za-z0-9+/=]{40,}\z",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.NonBacktracking);

    /// <summary>The comment's text, its leading <c>#</c>s removed and trimmed, is 40 or more of <c>[A-Za-z0-9+/=]</c>.</summary>
    private static bool IsBodyLine(ScannedComment comment) => BodyLine.IsMatch(comment.Text.TrimStart('#').Trim());

    /// <summary>
    /// A suspicious comment's matches (V and C trigger 1) are only the PEM private-key matcher's: judged with that matcher
    /// left out (in every copy, and the marker's name), nothing matches. GLM final review C1: nothing is cut out of the
    /// text, so a secret inside the header's dashes still counts (fails closed).
    /// </summary>
    private static bool OnlyAPemHeader(ScannedComment comment, DetectionRules rules) =>
        !JudgeComment(comment, rules, includePem: false).Suspicious;

    /// <summary>
    /// D4, comments: judged by V and rule C's trigger 1 only, in D4's three copies, after a leading marker is cut off;
    /// the marker's name is judged by V too. The matches are in the raw comment text.
    /// </summary>
    public static CommentJudgement JudgeComment(ScannedComment comment, DetectionRules rules) => JudgeComment(comment, rules, includePem: true);

    private static CommentJudgement JudgeComment(ScannedComment comment, DetectionRules rules, bool includePem)
    {
        var text = comment.Text;
        var matches = new List<(int, int)>();
        var texts = new List<string>();
        var from = 0;
        void Add(DecodedCopy copy, int offset, int start, int end)
        {
            if (end <= start)
                return;
            texts.Add(copy.Text[start..end]);
            var (s, e) = copy.Original(start, end);
            if (e > s)
            {
                matches.Add((offset + s, offset + e));
                texts.Add(text[(offset + s)..(offset + e)]);
            }
        }
        if (Exclusions.YamlMarkerPrefix.Match(text) is { Success: true } marker)
        {
            var name = marker.Groups["name"];
            foreach (var copy in ValueShapes.Copies(name.Value))
                foreach (var m in ValueShapes.Matches(copy.Text, rules.ValuePrefixes, includePem))
                {
                    Add(copy, name.Index, m.Start, m.End);
                    Add(copy, name.Index, m.SecretStart, m.SecretEnd);
                }
            from = marker.Length;
        }
        foreach (var copy in ValueShapes.Copies(text[from..]))
        {
            foreach (var m in ValueShapes.Matches(copy.Text, rules.ValuePrefixes, includePem))
            {
                Add(copy, from, m.Start, m.End);
                Add(copy, from, m.SecretStart, m.SecretEnd);
            }
            foreach (var (s, e) in CapabilityUrls.CommentMatches(copy.Text))
                Add(copy, from, s, e);
        }
        return new CommentJudgement(matches.Count > 0, matches.Distinct().ToList()) { MatchTexts = texts.Distinct().ToList() };
    }

    /// <summary>
    /// The documents of a read file that are Kubernetes Secrets: a root mapping holding a scalar <c>kind</c> equal
    /// (ordinal) to <c>Secret</c>.
    /// </summary>
    public static IReadOnlySet<int> SecretDocuments(ReadResult result) =>
        result.Scalars.Where(s => !s.IsKey && s.Path.Depth == 1 && s.Path.Segment is { Text: "kind" } && s.Value == "Secret")
            .Select(s => s.Document).ToHashSet();
}
