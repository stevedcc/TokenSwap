using System.Text.Json;
using SecretLocator;

namespace TswapCore.Extract;

/// <summary>
/// Brief B3a (#171), D8: the <c>elsewhere</c> scan (YAML files in B3a; JSON files too since brief B4b, D7, over their
/// character spans). After the plan, every stored or planned value is
/// looked for through B6's <see cref="SecretMatcher.Matches"/> (short values as whole tokens, overlaps resolved): the
/// vault's matcher and one over this run's planned values. Where: the raw text (backslash escapes decoded too, #538), every decoded scalar (keys and values),
/// every comment's text, each of those again in D4's decoded copies (a copy equal to its source skipped), and each decoded
/// value holding white space once more without it. A hit inside or overlapping a span the plan handles, or a marker's own
/// span, is skipped; every other gives one item per token, left in place, reason <c>elsewhere</c>, naming the secret
/// (<see cref="ExtractItem.SecretName"/>, its suffix removed, is never printed; the rendered name is). In JSON the skipped
/// marker spans are the string values that are whole markers with the <c>json</c> word, and a string that can't be
/// decoded, with no other item, gets a suspicious item (B4b D7). Brief B5f (#557), item A: only a secret-like value's
/// hits make items (<see cref="SecretLikeNames"/>, or the vault's matcher), except on an attached setting's token. Prints
/// nothing; keeps no text.
/// </summary>
public static class ElsewhereScan
{
    /// <summary>Test seam: called before each <see cref="SecretMatcher.Matches"/> call.</summary>
    internal static Action? MatchesForTests;

    /// <summary>A token of the raw text: a scalar (key or value) or a comment, with its span.</summary>
    private sealed record Token(int Start, int End, ScannedScalar? Scalar, ScannedComment? Comment);

    /// <summary>
    /// One hit: its span in the raw text (null when only its token is known), its token, the secret, and whether the vault's
    /// matcher found it (a value the vault held before this run).
    /// </summary>
    private sealed record Hit(int? RawStart, int? RawEnd, Token? Token, string Name, bool InVault);

    /// <summary>Brief B5f (#557), item A: the hits that make a stored or planned value secret-like.</summary>
    private const RuleHits SecretLikeHits =
        RuleHits.V | RuleHits.Entropy | RuleHits.Kubernetes | RuleHits.CapabilityUrl | RuleHits.CapabilityWord | RuleHits.Chosen;

    /// <summary>
    /// Brief B5f (#557), item A: the secret names of this run's values that are secret-like: a judgement that stores or
    /// plans the value has a V, entropy, Kubernetes or C hit or was chosen with <c>--convert</c>, or the value was in the
    /// vault before this run (a reused one; the vault matcher's hits count without this set). Brief B5g (#557), item 1 (the
    /// final review's ruling): a value <c>--convert</c> stored, a suggestion included (it gets its stored outcome back, with
    /// no <see cref="RuleHits.Chosen"/> hit), is secret-like too.
    /// </summary>
    internal static HashSet<string> SecretLikeNames(IEnumerable<ExtractItem> items) =>
        items.Where(i => i.SecretName is not null && i.Stored && i.Reason is not ItemReasons.Elsewhere
                && ((i.Judgement.Hits & SecretLikeHits) != 0 || i.ChosenByConvert || i.Reused is "vault" or "previous"))
            .Select(i => i.SecretName!).ToHashSet(StringComparer.Ordinal);

    private static readonly char[] WhiteSpace = [' ', '\t', '\r', '\n'];

    internal static void Run(List<ExtractItem> items, IReadOnlyList<InputEntry> entries, IReadOnlyDictionary<InputEntry, ScannedFile> files,
        IExtractVault vault, PlannedIndex planned, OutputRedaction redaction)
    {
        var secretLike = SecretLikeNames(items);
        var plannedNames = items.Where(i => i.SecretName is not null && i.Name is not null)
            .GroupBy(i => i.SecretName!, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First().Name!, StringComparer.Ordinal);
        SecretMatcher[] matchers = [vault.Matcher, planned.Matcher];
        foreach (var entry in entries.Where(e => e.Read && ((e.Format is InputFormat.Yaml && e.YamlText is not null)
                     || (e.Format is InputFormat.Json && e.JsonText is not null))))
        {
            var json = entry.Format is InputFormat.Json;
            var text = json ? entry.JsonText! : entry.YamlText!;
            var result = entry.Result!;
            var fileItems = items.Where(i => i.File.Entry == entry).ToList();
            // B4b D3: a JSON read's byte spans as character spans of its text, converted once per file (YAML's are characters).
            var chars = json ? ExtractPlan.JsonCharOffsets(text, result) : null;
            int At(int offset) => chars is null ? offset : chars[offset];
            // A zero-width scalar (an implicit empty value) is no token of the text.
            var tokens = result.Scalars.Where(s => s.End > s.Start).Select(s => new Token(At(s.Start), At(s.End), s, null))
                .Concat(result.Comments.Select(c => new Token(At(c.Start), At(c.End), null, c)))
                .OrderBy(t => t.Start).ThenBy(t => t.End).ToList();

            // Handled spans: every item the plan converts or leaves in place with a reason, and each marker's own span.
            var handled = fileItems.Where(i => i.Action is ItemAction.Converted or ItemAction.LeftInPlace && i.Scalar is not null)
                .Select(i => (Start: At(i.Scalar!.Start), End: At(i.Scalar.End))).ToList();
            if (json)
            {
                // B4b D7: a string value that is a whole marker with the json word (the value exclusion that silences it).
                foreach (var token in tokens)
                    if (token.Scalar is { IsKey: false, JsonType: JsonTokenType.String, Value: { } value }
                        && TswapMarkers.JsonMarker.Match(value) is { Success: true } marker && TswapMarkers.MarkerWords(marker).Contains("json"))
                        handled.Add((token.Start, token.End));
            }
            else
            {
                foreach (var comment in result.Comments)
                    if (TswapMarkers.YamlMarkerPrefix.Match(comment.Text) is { Success: true } marker)
                        handled.Add((comment.Start, comment.Start + 1 + marker.Index + marker.Length));
            }
            bool Overlaps(int start, int end) => handled.Any(h => (start < h.End && end > h.Start) || (start == end && start >= h.Start && start < h.End));

            var hits = new List<Hit>();
            // #538: only the raw text has its escapes decoded; the rest is decoded already, and once is enough (#539).
            IEnumerable<(SecretMatcher.MatchedSpan Span, bool InVault)> Matches(string s, bool decodeEscapes = false)
            {
                foreach (var matcher in matchers)
                {
                    MatchesForTests?.Invoke();
                    foreach (var span in matcher.Matches(s, decodeEscapes))
                        yield return (span, ReferenceEquals(matcher, vault.Matcher));
                }
            }

            // The raw text and its decoded copies, mapped back to raw offsets.
            foreach (var (span, inVault) in Matches(text, decodeEscapes: true))
                hits.Add(new Hit(span.Start, span.End, null, span.Token, inVault));
            foreach (var copy in ValueShapes.Copies(text).Skip(1).Where(c => c.Text != text))
                foreach (var (span, inVault) in Matches(copy.Text))
                {
                    var (s, e) = copy.Original(span.Start, span.End);
                    hits.Add(new Hit(s, e, null, span.Token, inVault));
                }
            // Each decoded scalar and comment, in its copies too, and a value holding white space without it: its token.
            foreach (var token in tokens)
            {
                var own = token.Scalar?.Value ?? token.Comment?.Text;
                if (own is null)
                    continue;
                var texts = new List<string> { own };
                texts.AddRange(ValueShapes.Copies(own).Skip(1).Select(c => c.Text).Where(c => c != own));
                if (token.Scalar is { IsKey: false } && own.IndexOfAny(WhiteSpace) >= 0)
                    texts.Add(string.Concat(own.Split(WhiteSpace)));
                foreach (var t in texts.Distinct(StringComparer.Ordinal))
                    foreach (var (span, inVault) in Matches(t))
                        hits.Add(new Hit(null, null, token, span.Token, inVault));
            }

            var found = new Dictionary<Token, SortedSet<string>>();
            var rootNames = new SortedSet<string>(StringComparer.Ordinal);
            // Brief B5f (#557), item A: the names found that are secret-like (only their repeats are listed).
            var listed = new HashSet<string>(StringComparer.Ordinal);
            foreach (var hit in hits)
            {
                var name = Strip(hit.Name);
                if (hit.InVault || secretLike.Contains(name))
                    listed.Add(name);
                Token? token;
                if (hit.Token is { } t)
                {
                    if (Overlaps(t.Start, t.End))
                        continue;
                    token = t;
                }
                else
                {
                    if (Overlaps(hit.RawStart!.Value, hit.RawEnd!.Value))
                        continue;
                    token = TokenOf(tokens, hit.RawStart!.Value);
                    if (token is null)
                    {
                        rootNames.Add(name);
                        continue;
                    }
                    // GLM r4 M-1: a token whose own item converts this same secret gets nothing more.
                    if (token.Scalar is not null && fileItems.Any(i => ReferenceEquals(i.Scalar, token.Scalar)
                            && i.Action is ItemAction.Converted && i.SecretName == name))
                        continue;
                }
                if (!found.TryGetValue(token, out var names))
                    found[token] = names = new SortedSet<string>(StringComparer.Ordinal);
                names.Add(name);
            }

            var file = files[entry];
            foreach (var (token, names) in found)
            {
                // Brief B5f (#557), item A: a token holding no secret-like value gets no elsewhere item (its own item, if any,
                // stays), unless it is an attached setting's (B3b D5.10: the elsewhere item withdraws the attachment).
                var name = names.FirstOrDefault(listed.Contains);
                if (name is null)
                {
                    if (token.Scalar is null || !fileItems.Any(i => i.Action is ItemAction.Attached && ReferenceEquals(i.Scalar, token.Scalar)))
                        continue;
                    name = names.First();
                }
                // On a token that already has a suspicious item, the elsewhere item replaces it; brief B5b (#557), item 1
                // (R2-C5): a setting's item too (fail-closed: reported once, left in place, no longer a suggestion).
                items.RemoveAll(i => i.File.Entry == entry && i.Action is ItemAction.Suspicious or ItemAction.Setting
                    && (token.Scalar is not null
                        ? ReferenceEquals(i.Scalar, token.Scalar)
                        : i.Source is ItemSource.Comment && i.Line == token.Comment!.Line && i.Column == token.Comment.Column));
                items.Add(Item(file, token, result, redaction, NameOf(name, plannedNames, vault, redaction)) with { SecretName = name });
            }
            if (rootNames.FirstOrDefault(listed.Contains) is { } rootName)
                items.Add(new ExtractItem(file, ItemSource.Value, 1, 1, KeyPath.Root, OutputRedaction.Generated("(root)"), 1, 1, Judgement())
                {
                    Name = NameOf(rootName, plannedNames, vault, redaction),
                    SecretName = rootName,
                });

            // B4b D7 (fail-closed, B6 D6's reason): a JSON string (key or value) that can't be decoded hides a value spelled
            // with escapes inside it from the decoded scan and F; with no item after judgement and this scan, it is suspicious.
            if (json)
                foreach (var token in tokens)
                    if (token.Scalar is { Value: null, JsonType: JsonTokenType.String or JsonTokenType.PropertyName } scalar
                        && !items.Any(i => i.File.Entry == entry && ReferenceEquals(i.Scalar, scalar)))
                        items.Add(Item(file, token, result, redaction, null, Undecodable()));
        }
    }

    /// <summary>A matched token's name without its <c>:previous</c> or <c>:discarded</c> suffix.</summary>
    private static string Strip(string token)
    {
        foreach (var suffix in new[] { ":previous", SecretsDb.DiscardedSuffix })
            if (token.EndsWith(suffix, StringComparison.Ordinal))
                return token[..^suffix.Length];
        return token;
    }

    private static RedactedText NameOf(string name, IReadOnlyDictionary<string, RedactedText> planned, IExtractVault vault, OutputRedaction redaction) =>
        planned.TryGetValue(name, out var rendered) ? rendered : redaction.VaultName(vault.Matcher.RedactName(name));

    /// <summary>
    /// D8: the token a raw hit at <paramref name="start"/> maps to: the one holding it, else the first after it, else the
    /// file's last token; null when the file has none.
    /// </summary>
    private static Token? TokenOf(List<Token> tokens, int start) =>
        tokens.FirstOrDefault(t => t.Start <= start && start < t.End)
        ?? tokens.FirstOrDefault(t => t.Start >= start)
        ?? tokens.LastOrDefault();

    private static Judgement Judgement() =>
        new(RuleHits.None, TableRow.None, TableCell.ExcludedShape, ItemAction.LeftInPlace, ItemReasons.Elsewhere, false);

    /// <summary>B4b D7: the suspicious item of a JSON string that can't be decoded.</summary>
    private static Judgement Undecodable() =>
        new(RuleHits.None, TableRow.None, TableCell.Suspicious, ItemAction.Suspicious, null, false);

    private static ExtractItem Item(ScannedFile file, Token token, ReadResult result, OutputRedaction redaction, RedactedText? name,
        Judgement? judgement = null)
    {
        if (token.Comment is { } comment)
            return new ExtractItem(file, ItemSource.Comment, comment.Line, comment.Column, KeyPath.Root, OutputRedaction.Generated("(comment)"), 0, 0,
                judgement ?? Judgement()) { Name = name };
        var scalar = token.Scalar!;
        var canonical = KeyPathText.Canonical(scalar.Path);
        var duplicate = result.Scalars.TakeWhile(s => !ReferenceEquals(s, scalar))
            .Count(s => s.Document == scalar.Document && s.IsKey == scalar.IsKey && KeyPathText.Canonical(s.Path) == canonical) + 1;
        return new ExtractItem(file, scalar.IsKey ? ItemSource.Key : ItemSource.Value, scalar.Line, scalar.Column, scalar.Path,
            redaction.KeyPath(scalar.Path, keyItem: scalar.IsKey), scalar.Document, duplicate, judgement ?? Judgement())
        { Name = name, Value = scalar.Value, Scalar = scalar };
    }
}
