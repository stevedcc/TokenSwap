using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using TswapCore.Agent;
using TswapCore.Fields;
using TswapCore.Fingerprints;

namespace TswapCore.Extract;

/// <summary>
/// Brief T72b (#171), D10: settings beside a secret. Brief B5b (#557), item 1: a candidate is a
/// <see cref="ItemAction.Setting"/> item (a K-only value of a setting shape under a setting key, suggested and not
/// stored); every candidate is suggested, its rule line replaced by a note when a never-suggest cause holds or it has no
/// target. The demotion predicates (<see cref="HoldsKnownValue"/>) are shared with <see cref="NeverSuggest"/>.
/// </summary>
public static class SettingShapes
{
    /// <summary>Test seam: false switches off the redacted-segment cause, so the field gate can be seen on its own.</summary>
    internal static bool RedactedSegmentCauseForTests = true;

    /// <summary>Brief B5b (#557), item 1: test seam, false skips the demotion of settings (the elsewhere-beats-setting row only).</summary>
    internal static bool DemoteForTests = true;

    public static readonly IReadOnlyList<string> SettingWords =
    [
        "url", "uri", "endpoint", "host", "hostname", "port", "realm", "region", "issuer", "audience", "scope", "scopes", "ttl",
        "timeout", "expiry", "expires", "lifetime", "interval", "policy", "rotation", "count", "length", "size", "min", "max",
        "format", "type", "kind", "algorithm", "alg", "version", "encoding", "mode", "enabled",
    ];

    private static readonly string[] NumberWords =
        ["port", "ttl", "timeout", "expiry", "expires", "lifetime", "interval", "count", "length", "size", "min", "max", "version"];

    private static readonly string[] TimeWords = ["ttl", "timeout", "expiry", "expires", "lifetime", "interval"];

    private static readonly string[] Identifiers =
    [
        "bearer", "basic", "digest", "jwt", "oauth", "oauth2", "oidc", "saml", "hs256", "hs384", "hs512", "rs256", "rs384", "rs512",
        "es256", "es384", "es512", "ps256", "eddsa", "sha1", "sha256", "sha512", "aes-128-gcm", "aes-256-gcm", "pbkdf2", "argon2id",
        "bcrypt", "scrypt", "none", "strict", "lax", "required", "optional",
        // Brief B5f (#557), item D: the HMAC family.
        "hmac-md5", "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512",
    ];

    private static readonly string[] PinWords = ["pin", "passcode", "otp", "totp", "hotp", "code", "cvv", "cvc"];

    private static readonly string[] ReservedFields = ["consumers", "source", "kind", "expires", "rotate", "plain-type"];

    private const RegexOptions Options = RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;
    private static readonly Regex Number = new(@"\A[0-9]{1,5}(?:\.[0-9]{1,3})?\z", Options);
    private static readonly Regex Duration = new(@"\A[0-9]{1,5}(?:[mM][sS]|[sSmMhHdD])\z", Options);
    private static readonly Regex Word = new(@"\A\.?[a-z]+(?:[-_.][a-z]+)*\z", Options);
    private static readonly Regex Version = new(@"\Av[0-9]{1,2}(?:\.[0-9]{1,2})?\z", Options);
    private static readonly Regex KubernetesType = new(@"\Akubernetes\.io/[a-z0-9]+(?:[-.][a-z0-9]+)*\z", Options);
    private static readonly Regex DottedQuad = new(@"\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}\z", Options);

    /// <summary>The last key's last word is a setting word.</summary>
    public static bool IsSettingKey(IReadOnlyList<string> lastKeyWords) => lastKeyWords.Count > 0 && SettingWords.Contains(lastKeyWords[^1]);

    /// <summary>
    /// Brief B5b (#557), item 1: a K-only value that is a setting: a setting key, a setting shape, and none of the
    /// item-local never-suggest causes (random-looking, a PIN word on the path, a capability word on the path).
    /// </summary>
    public static bool IsSetting(string value, KeyPath path, IReadOnlyList<string> lastKeyWords) =>
        IsSettingKey(lastKeyWords) && Shape(value, lastKeyWords) is not null && !FieldSecretCheck.LooksRandom(value)
        && !HasPinWord(path) && !CapabilityUrls.HasCapabilityWord(path);

    internal static bool HasPinWord(KeyPath path) =>
        path.Segments().Any(s => s.Text is { } t && KeyWords.Words(t).Any(w => PinWords.Any(w.StartsWith)));

    /// <summary>Brief B5b (#557), item 1: the judgement a setting would have had (its stored outcome), else the item's own.</summary>
    public static Judgement Effective(ExtractItem item) => item.Judgement.StoredOutcome ?? item.Judgement;

    /// <summary>Brief B5d (#557), decision 5: an attach entry's reason at a suggestion <c>--convert</c> stores.</summary>
    public const string ConvertOption = "convert-option";

    /// <summary>Brief B5b (#557), item 1: the note in place of the rule line of a setting with no target.</summary>
    public const string NoTargetNote = "(no secret beside it to attach to)";

    private const string NoRuleNote = "(no rule can be printed for this location)";

    /// <summary>D10's shape of a value under a key whose last key has <paramref name="lastKeyWords"/>, the first that matches; null for none.</summary>
    public static string? Shape(string value, IReadOnlyList<string> lastKeyWords)
    {
        var last = lastKeyWords.Count > 0 ? lastKeyWords[^1] : "";
        if (IsUrl(value))
            return "url";
        if (NumberWords.Contains(last) && (Number.IsMatch(value) || (TimeWords.Contains(last) && Duration.IsMatch(value))))
            return "number";
        if (value.Equals("true", StringComparison.OrdinalIgnoreCase) || value.Equals("false", StringComparison.OrdinalIgnoreCase))
            return "boolean";
        if (Identifiers.Any(i => i.Equals(value, StringComparison.OrdinalIgnoreCase)))
            return "identifier";
        if (IsHost(value))
            return "host";
        // Brief B5b (#557), item 2 (R2-M2): a Kubernetes Secret type, only under a type or kind key.
        if (last is "type" or "kind" && (value == "Opaque" || KubernetesType.IsMatch(value)))
            return "kubernetes-type";
        return null;
    }

    private static bool HasEndSpace(string value) => value.Length > 0 && (char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1]));

    private static bool IsUrl(string value)
    {
        if (value.Length > 2048 || value.Contains('\\') || HasEndSpace(value) || value.Contains('?') || value.Contains('#'))
            return false;
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || uri.UserInfo.Length > 0)
            return false;
        var schemeEnd = value.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
            return false;
        var authorityStart = schemeEnd + 3;
        var pathStart = value.IndexOf('/', authorityStart);
        var authority = pathStart < 0 ? value[authorityStart..] : value[authorityStart..pathStart];
        if (authority.Contains('@') || !HostRule(uri, authority))
            return false;
        if (pathStart < 0)
            return true;
        foreach (var segment in value[pathStart..].Split('/'))
        {
            if (segment.Length == 0)
                continue;
            var decoded = ValueShapes.PercentDecodeOnce(segment).Text;
            if (decoded is "." or ".." || !WordShaped(decoded))
                return false;
            if (CapabilityUrls.SegmentWords(decoded.ToLowerInvariant()).Any(w => CapabilityUrls.HookStems.Any(w.StartsWith)))
                return false;
        }
        return true;
    }

    private static bool IsHost(string value)
    {
        if (value.Length == 0 || HasEndSpace(value) || value.Contains('?') || value.Contains('#') || value.Contains('@'))
            return false;
        if (!Uri.TryCreate("http://" + value, UriKind.Absolute, out var uri) || uri.AbsolutePath != "/" || uri.UserInfo.Length > 0
            || uri.Query.Length > 0 || uri.Fragment.Length > 0 || value.Contains('/') || value.Contains('\\'))
            return false;
        return HostRule(uri, value);
    }

    /// <summary>D10's host rule over <see cref="Uri.Host"/>, with the authority's host text as written for the IPv4 fix.</summary>
    internal static bool HostRule(Uri uri, string authority)
    {
        var hostText = authority;
        var colon = hostText.LastIndexOf(':');
        if (colon >= 0)
        {
            if (!hostText[(colon + 1)..].All(char.IsAsciiDigit) || colon == hostText.Length - 1)
                return false;
            hostText = hostText[..colon];
        }
        var host = uri.Host;
        if (host == "localhost")
            return true;
        if (uri.HostNameType is UriHostNameType.IPv4)
            return DottedQuad.IsMatch(hostText) && hostText.Split('.').All(p => int.Parse(p, System.Globalization.CultureInfo.InvariantCulture) <= 255);
        if (uri.HostNameType is not UriHostNameType.Dns || hostText.EndsWith('.') || CapabilityUrls.IsListed(host.ToLowerInvariant()))
            return false;
        var labels = hostText.Split('.');
        return labels.Length >= 2 && labels.All(l => l.Length > 0 && !l.StartsWith("xn--", StringComparison.OrdinalIgnoreCase) && WordShaped(l))
            && !labels.All(l => l.All(char.IsAsciiDigit));
    }

    /// <summary>Word-shaped, case-sensitive: a word run, a <c>vN[.N]</c>, one of four auth names, or at most 3 digits.</summary>
    internal static bool WordShaped(string text) =>
        (text.Length <= 32 && Word.IsMatch(text)) || Version.IsMatch(text) || text is "oauth1" or "oauth2" or "saml2" or "auth0"
        || (text.Length is >= 1 and <= 3 && text.All(char.IsAsciiDigit));

    /// <summary>The design's field-name rule (a pure function): lower-case, <c>[^a-z0-9_-]</c> to <c>-</c>, collapsed, trimmed, 64; reserved names get <c>setting-</c>.</summary>
    public static string AttachFieldName(string key)
    {
        var name = OutputRedaction.NameForm(key);
        if (name.Length > 64)
            name = name[..64].TrimEnd('-');
        if (ReservedFields.Contains(name))
            name = "setting-" + name;
        return name.Length > 64 ? name[..64] : name;
    }

    // ------------------------------------------------------------------ the run

    /// <summary>One target of a candidate: a stored item beside it, or a valid marker's name.</summary>
    public sealed record Target(ExtractItem? Item, RedactedText Name, IReadOnlyList<string> LastKeyWords)
    {
        /// <summary>Brief B3b (#171), D2: the raw secret name (the item's SecretName, or the marker's name); never printed.</summary>
        public string? SecretName { get; init; }

        /// <summary>Brief B3b (#171), D2: the target's key path as <see cref="OutputRedaction.KeyPath"/> renders it.</summary>
        public RedactedText KeyPath { get; init; } = OutputRedaction.Generated("");

        public override string ToString() => "Target";
    }

    /// <summary>
    /// Brief B3b (#171), D2: one applied entry's outcome at one read file. <see cref="Reason"/> null: every condition of
    /// "Suggested, exactly" holds (with <see cref="AttachTargets"/>' targets). ToString prints the reason only.
    /// </summary>
    public sealed record AttachVerdict(AttachEntry Entry, ScannedFile File, ExtractItem? Item, ScannedScalar? Scalar,
        IReadOnlyList<Target> Targets, string? Reason)
    {
        public override string ToString() => $"AttachVerdict({Reason})";
    }

    /// <summary>What D10 adds to a scan.</summary>
    public sealed record Settings(List<ExtractSuggestion> Suggestions, List<WouldAttach> WouldAttach, List<ExtractNote> Notes)
    {
        public override string ToString() => $"Settings({Suggestions.Count})";
    }

    private sealed record Candidate(ExtractItem Item, string Shape, IReadOnlyList<string> LastKeyWords);

    /// <summary>
    /// D10 over a scan's items. Brief B3b (#171), D2: the attach notes and would-attach items are rendered from
    /// <paramref name="verdicts"/> (null: none); a real run (<paramref name="realRun"/>) renders no would-attach.
    /// </summary>
    public static Settings Run(IReadOnlyList<ExtractItem> items, OutputRedaction redaction, OperatorRules operatorRules,
        ProcessHardening.Platform platform, IReadOnlyList<ScannedFile> files, IExtractVault? vault = null,
        IReadOnlyList<AttachVerdict>? verdicts = null, bool realRun = false)
    {
        vault ??= ExtractVault.Empty;
        var settings = new Settings([], [], []);
        var values = items.Where(i => i.Source is ItemSource.Value && i.Scalar is not null).ToList();
        var candidates = new Dictionary<ExtractItem, Candidate>();
        foreach (var item in values)
            if (CandidateOf(item) is { } c)
                candidates[item] = c;
        // Brief B5b (#557), item 1: every setting is suggested, so nothing left unstored under a key word is hidden; a
        // never-suggest cause or a missing target replaces its rule line with a note.
        var notTargets = AttachCandidates(values);
        foreach (var (item, candidate) in candidates)
        {
            var never = NeverSuggest(item, items, redaction, vault);
            var targets = Targets(item, candidate, values, notTargets, redaction);
            var location = LocationKey(item, redaction);
            var printed = AttachEntry.Print(item.File.Entry.RealPath ?? "", item.Path, item.Document, item.Duplicate,
                seg => seg.Text is { } t && redaction.Matches(t));
            string? note = never ? NoRuleNote
                : targets.Count == 0 ? NoTargetNote
                : operatorRules.Status is OperatorRulesStatus.Unverified or OperatorRulesStatus.Ignored or OperatorRulesStatus.Unsupported
                ? $"(operator rules aren't applied here: {operatorRules.Reason})"
                : platform is ProcessHardening.Platform.MacOs ? "(attach entries can't be made on macOS: rule add attach-setting needs Linux)"
                : printed is null || LocationMatches(item, redaction) || item.Scalar?.Env is not null ? NoRuleNote
                : null;
            var entry = note is null ? OutputRedaction.Entry(printed!.Replace("'", "'\\''")) : null;
            settings.Suggestions.Add(new ExtractSuggestion(item, candidate.Shape, location,
                entry is null ? null : $"sudo tswap extract rule add attach-setting '{entry.Text}'", entry, note)
                { TargetName = targets.FirstOrDefault()?.Name });
        }
        Render(verdicts ?? [], redaction, settings, realRun);
        return settings;
    }

    /// <summary>Brief B5b (#557), item 1: only a <see cref="ItemAction.Setting"/> item, judged on its stored outcome's hits and row.</summary>
    private static Candidate? CandidateOf(ExtractItem item)
    {
        var j = Effective(item);
        if (item.Action is not ItemAction.Setting || !j.Hits.HasFlag(RuleHits.K) || j.Row is not TableRow.None || item.Value is not { } value)
            return null;
        var last = KeyWords.LastKey(item.Path);
        var words = last is null ? [] : KeyWords.Words(last);
        return IsSettingKey(words) && Shape(value, words) is { } shape ? new Candidate(item, shape, words) : null;
    }

    /// <summary>
    /// Brief B5b (#557), item 1, ruled by the orchestrator 2026-12-13 (ruling A): an attach entry's candidate is a setting,
    /// or (today's rule, so attached outcomes don't change) a stored item with a K hit, row None, a setting key and a setting
    /// shape, such as a setting on a marker-text line. Suggestions take <see cref="CandidateOf"/> only.
    /// </summary>
    private static Candidate? AttachCandidateOf(ExtractItem item)
    {
        if (CandidateOf(item) is { } setting)
            return setting;
        var j = item.Judgement;
        if (!item.Stored || !j.Hits.HasFlag(RuleHits.K) || j.Row is not TableRow.None || item.Value is not { } value)
            return null;
        var last = KeyWords.LastKey(item.Path);
        var words = last is null ? [] : KeyWords.Words(last);
        return IsSettingKey(words) && Shape(value, words) is { } shape ? new Candidate(item, shape, words) : null;
    }

    /// <summary>Every attach candidate among <paramref name="values"/>: none of them is a target (a setting is no secret).</summary>
    private static Dictionary<ExtractItem, Candidate> AttachCandidates(IReadOnlyList<ExtractItem> values)
    {
        var candidates = new Dictionary<ExtractItem, Candidate>();
        foreach (var value in values)
            if (AttachCandidateOf(value) is { } c)
                candidates[value] = c;
        return candidates;
    }

    /// <summary>
    /// D10's never-suggest causes; from B3a (D4) also an F hit and a value holding a stored value. Brief B5b (#557), item 1:
    /// hits and row from <see cref="Effective"/>, and the stored and run values through <see cref="HoldsKnownValue"/>.
    /// </summary>
    internal static bool NeverSuggest(ExtractItem item, IReadOnlyList<ExtractItem> all, OutputRedaction redaction, IExtractVault? vault = null)
    {
        var j = Effective(item);
        if ((j.Hits & (RuleHits.V | RuleHits.Entropy | RuleHits.Kubernetes | RuleHits.CapabilityUrl | RuleHits.CapabilityWord | RuleHits.F)) != 0)
            return true;
        if (j.Row is not TableRow.None || item.Value is not { } value || FieldSecretCheck.LooksRandom(value))
            return true;
        var segments = item.Path.Segments();
        if (HasPinWord(item.Path))
            return true;
        if (CapabilityUrls.HasCapabilityWord(item.Path))
            return true;
        if (RedactedSegmentCauseForTests && segments.Any(s => s.Index is null && (s.Text is not { } t || redaction.Matches(t))))
            return true;
        if (KeyWords.LastKey(item.Path) is { } last && redaction.Matches(AttachFieldName(last)))
            return true;
        // F against the run's other values: planned values and suspicious value scalars', but never the item's own; from B3b
        // (D2, controller ruling on GLM r3 minor 2) also every stored key item's text and every stored value's decoding.
        // Brief B5b (#557), GLM final review C2: only the item itself is left out (reference identity), as DemoteSettings
        // does, so another item holding the same value (a suspicious one, or a setting demoted by it) still counts.
        var others = all.Where(i => !ReferenceEquals(i, item) && i.Source is ItemSource.Value && i.Value is { Length: > 0 }
            && (i.Stored || i.Action is ItemAction.Suspicious)).Select(i => i.Value!)
            .Concat(all.Where(i => !ReferenceEquals(i, item) && i.Source is ItemSource.Key && i.Stored && i.Value is { Length: > 0 }).Select(i => i.Value!))
            .Concat(all.Where(i => !ReferenceEquals(i, item) && i.Source is not ItemSource.Comment && i.Stored
                    && i.StoredValue is { Length: > 0 } d && d != i.Value)
                .Select(i => i.StoredValue!))
            .Distinct(StringComparer.Ordinal).ToList();
        return HoldsKnownValue(value, item.Path, others, vault);
    }

    /// <summary>
    /// Brief B5b (#557), item 1: the predicates a setting's demotion and <see cref="NeverSuggest"/> share. True when the
    /// value or one of its copies (B3b D2, controller ruling 2026-12-08: each copy ElsewhereScan reads), or a segment of
    /// its key path, or its last key's field name, holds a stored vault value (<paramref name="vault"/>'s index) or one
    /// of <paramref name="others"/> (this run's stored and flagged values), each matched by fingerprint in process.
    /// </summary>
    internal static bool HoldsKnownValue(string value, KeyPath path, IReadOnlyList<string> others, IExtractVault? vault)
    {
        var texts = KnownValueTexts(value, path);
        if (vault is not null && texts.Any(c => FieldSecretCheck.Refusal(vault.Index, null, "x", "x", c) is not null))
            return true;
        return others.Count > 0 && ContainsAny(others, texts);
    }

    /// <summary>The texts <see cref="HoldsKnownValue"/> looks in: the value and its copies, the key path's segments, the field name.</summary>
    private static List<string> KnownValueTexts(string value, KeyPath path)
    {
        var texts = Copies(value);
        texts.AddRange(path.Segments().Where(s => s.Text is { Length: > 0 }).Select(s => s.Text!));
        if (KeyWords.LastKey(path) is { } last)
            texts.Add(AttachFieldName(last));
        return texts;
    }

    /// <summary>
    /// Brief B5g (#557), item 1: the revival decision (<c>DemoteSettings</c>'s; <see cref="NeverSuggest"/> keeps
    /// <see cref="HoldsKnownValue"/>): the same texts, holding a value that is not all digits and is 8 characters or longer
    /// (<see cref="ShortValues"/>). <paramref name="others"/> come filtered; a vault hit counts unless the stored value it
    /// shows is short or numeric: a plain hit's text, or a base64 or base64url hit's decoding. Any other hit (a value
    /// without its white space, another Unicode spelling, an encoding that doesn't decode) counts (fail-closed: revived).
    /// </summary>
    /// <returns>
    /// What revives it (the final review's fix 2), or null: the first vault hit's secret name (its set-aside suffix
    /// removed), else the index in <paramref name="others"/> of the first value found.
    /// </returns>
    internal static Reviver? RevivingValue(string value, KeyPath path, IReadOnlyList<string> others, IExtractVault? vault)
    {
        var texts = KnownValueTexts(value, path);
        if (vault is not null)
            foreach (var text in texts)
                foreach (var (spelling, hit) in FieldSecretCheck.Hits(vault.Index, text))
                    if (!ShowsShortValue(spelling, hit))
                        return new Reviver(null, hit.Name.EndsWith(SecretsDb.DiscardedSuffix, StringComparison.Ordinal)
                            ? hit.Name[..^SecretsDb.DiscardedSuffix.Length] : hit.Name);
        return others.Count > 0 && FirstContained(others, texts) is { } index ? new Reviver(index, null) : null;
    }

    /// <summary>What revived a setting: an index into the run's values, or a vault secret's name. Never a value.</summary>
    internal sealed record Reviver(int? Other, string? VaultName);

    /// <summary>Brief B5g (#557), item 1: whether a vault hit's stored value is known to be short or numeric.</summary>
    private static bool ShowsShortValue(string spelling, FingerprintHit hit)
    {
        var window = spelling.Substring(hit.Start, hit.Length);
        var stored = hit.Kind switch
        {
            VariantKind.Plain => window,
            VariantKind.Base64 => Decoded(window),
            VariantKind.Base64Url => Decoded(window.Replace('-', '+').Replace('_', '/') + new string('=', (4 - window.Length % 4) % 4)),
            _ => null,
        };
        return stored is not null && ShortValues.IsShortOrNumeric(stored);
    }

    private static string? Decoded(string base64)
    {
        try
        {
            return new UTF8Encoding(false, true).GetString(Convert.FromBase64String(base64));
        }
        catch (Exception ex) when (ex is FormatException or DecoderFallbackException)
        {
            return null;
        }
    }

    /// <summary>B3b D2: the value, then its percent-decoded and format-stripped copies (ValueShapes.Copies), each copy equal to the value skipped.</summary>
    private static List<string> Copies(string value) =>
        [value, .. ValueShapes.Copies(value).Skip(1).Select(c => c.Text).Where(t => t.Length > 0 && t != value).Distinct(StringComparer.Ordinal)];

    /// <summary><see cref="FieldSecretCheck.Refusal"/> over an index fingerprinted in process under a random key, for any candidate.</summary>
    private static bool ContainsAny(IReadOnlyList<string> values, IReadOnlyList<string> candidates) =>
        WithIndex(values, index => candidates.Any(c => FieldSecretCheck.Refusal(index, null, "x", "x", c) is not null));

    /// <summary>The final review's fix 2: the index of the first of <paramref name="values"/> a candidate holds, or null.</summary>
    private static int? FirstContained(IReadOnlyList<string> values, IReadOnlyList<string> candidates) =>
        WithIndex(values, index => candidates.SelectMany(c => FieldSecretCheck.Hits(index, c))
            .Select(h => (int?)int.Parse(h.Hit.Name.AsSpan(1), System.Globalization.CultureInfo.InvariantCulture)).FirstOrDefault());

    /// <summary>Runs <paramref name="use"/> over an index of <paramref name="values"/> (named <c>v0</c>, <c>v1</c>, …) under a random key.</summary>
    private static T WithIndex<T>(IReadOnlyList<string> values, Func<FingerprintIndex, T> use)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            using var keys = FingerprintKeys.Derive(key);
            var sets = values.Select((v, i) =>
            {
                var bytes = Encoding.UTF8.GetBytes(v);
                try { return ($"v{i}", false, Fingerprinter.Compute(bytes, keys)); }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            }).ToList();
            return use(FingerprintIndex.Build(sets, keys));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>The other stored non-candidate items of the same mapping, and valid markers there; then the stem's choice.</summary>
    private static List<Target> Targets(ExtractItem item, Candidate candidate, IReadOnlyList<ExtractItem> values,
        Dictionary<ExtractItem, Candidate> candidates, OutputRedaction redaction)
    {
        var all = new List<Target>();
        var parent = item.Path.Parent;
        if (parent is null || item.Path.Depth == 0)
            return all;
        foreach (var other in values)
        {
            if (other == item || other.File != item.File || other.Document != item.Document || !ReferenceEquals(other.Path.Parent, parent))
                continue;
            if (other.Stored && !candidates.ContainsKey(other) && other.Name is { } name)
                all.Add(new Target(other, name, KeyWords.LastKey(other.Path) is { } k ? KeyWords.Words(k) : [])
                    { SecretName = other.SecretName, KeyPath = other.KeyPathText });
        }
        foreach (var marker in Markers(item, redaction))
            all.Add(marker);
        var stem = candidate.LastKeyWords.Take(candidate.LastKeyWords.Count - 1).ToList();
        if (stem.Count == 0)
            return all;
        var matching = all.Where(t => t.LastKeyWords.Take(stem.Count).SequenceEqual(stem)).ToList();
        return matching.Count > 0 ? matching : all;
    }

    /// <summary>Valid markers among a candidate's siblings (YAML: a comment on a sibling's last line; JSON: a marker string with json).</summary>
    private static IEnumerable<Target> Markers(ExtractItem item, OutputRedaction redaction)
    {
        var entry = item.File.Entry;
        var result = entry.Result!;
        var parent = item.Path.Parent!;
        foreach (var sibling in result.Scalars.Where(s => !s.IsKey && s.Document == item.Document && ReferenceEquals(s.Path.Parent, parent)
                     && !ReferenceEquals(s, item.Scalar)))
        {
            var marker = MarkerOf(entry, sibling);
            if (marker is null)
                continue;
            var words = Exclusions.MarkerWords(marker);
            if (words.Contains("previous") || words.Contains("discarded"))
                continue;
            var name = marker.Groups["name"].Value;
            if (ValueShapes.Hits(name, []) || ValueShapes.Entropy(name, []) || redaction.Judged(name) is not { } rendered)
                continue;
            yield return new Target(null, rendered, KeyWords.LastKey(sibling.Path) is { } k ? KeyWords.Words(k) : [])
                { SecretName = name, KeyPath = redaction.KeyPath(sibling.Path) };
        }
    }

    /// <summary>D11's location key: the key-path text, <c>@document</c>, and <c>~duplicate</c> when 2 or more.</summary>
    internal static RedactedText LocationKey(ExtractItem item, OutputRedaction redaction) =>
        redaction.KeyPath(item.Path, suffix: "@" + item.Document + (item.Duplicate >= 2 ? "~" + item.Duplicate : ""));

    /// <summary>A location key D7's output rule matches: its rendering kept no file-derived text.</summary>
    private static bool LocationMatches(ExtractItem item, OutputRedaction redaction) =>
        !LocationKey(item, redaction).Parts.Any(p => p.Kind is RedactedPartKind.File);

    /// <summary>
    /// A candidate's targets for attaching (B3b D2): <see cref="Targets"/>, then a marker target only while the vault holds
    /// its name live (burned included; deleted and absent dropped; skipped with <see cref="ExtractVault.Empty"/>), named as
    /// the vault names it, then one target per secret (the first in Targets' order). Empty for a non-candidate.
    /// </summary>
    public static IReadOnlyList<Target> AttachTargets(ExtractItem item, IReadOnlyList<ExtractItem> items, OutputRedaction redaction,
        IExtractVault vault)
    {
        if (AttachCandidateOf(item) is not { } candidate)
            return [];
        var values = items.Where(i => i.Source is ItemSource.Value && i.Scalar is not null).ToList();
        var candidates = AttachCandidates(values);
        var empty = ReferenceEquals(vault, ExtractVault.Empty);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<Target>();
        foreach (var target in Targets(item, candidate, values, candidates, redaction))
        {
            var kept = target;
            if (target.Item is null && !empty)
            {
                if (target.SecretName is not { } name || !vault.LiveNames.Contains(name))
                    continue;
                kept = target with { Name = redaction.VaultName(vault.Matcher.RedactName(name)) };
            }
            if (target.SecretName is { } secret && !seen.Add(secret))
                continue;
            result.Add(kept);
        }
        return result;
    }

    /// <summary>
    /// Brief B3c (#171), D5.7: the part of <see cref="Verdicts"/> before <c>no-target</c>, shared so the two can't drift:
    /// <c>not-a-setting-key</c>, <c>never-suggest</c>, <c>no-shape</c>, or null when the location's item is a candidate that
    /// may be suggested.
    /// </summary>
    public static string? LocationVerdict(ExtractItem? item, ScannedScalar scalar, IReadOnlyList<ExtractItem> items, OutputRedaction redaction,
        IExtractVault vault)
    {
        var lastKey = KeyWords.LastKey(scalar.Path);
        var words = lastKey is null ? [] : KeyWords.Words(lastKey);
        // Brief B5b (#557), item 1 (R2-I2): a setting is judged on its stored outcome's hits and row.
        var j = item is null ? null : Effective(item);
        return item is null || !j!.Hits.HasFlag(RuleHits.K) || j.Row is not TableRow.None || !IsSettingKey(words)
                ? "not-a-setting-key"
            : NeverSuggest(item, items, redaction, vault) ? "never-suggest"
            : AttachCandidateOf(item) is null ? "no-shape"
            : null;
    }

    /// <summary>
    /// Brief B3c (#171), D5.7 (controller ruling 2026-12-08): the value scalar a parsed key part names in a read file (its
    /// path, document and duplicate ordinal), the lookup <see cref="Verdicts"/> makes; null when there is none.
    /// </summary>
    public static ScannedScalar? ScalarAt(ScannedFile file, AttachEntry.KeyPartValue part) => ScalarAt(file.Entry, part);

    /// <summary>Brief B5d (#557), decision 3: <see cref="ScalarAt(ScannedFile, AttachEntry.KeyPartValue)"/> over a read entry.</summary>
    internal static ScannedScalar? ScalarAt(InputEntry entry, AttachEntry.KeyPartValue part) =>
        entry.Result!.Scalars.FirstOrDefault(s => !s.IsKey && s.Document == part.Document && SamePath(s.Path, part)
            && Duplicate(entry, s) == part.Ordinal);

    /// <summary>Brief B5d (#557), decision 3: the path's elements equal the key part's (a split env entry's path too).</summary>
    internal static bool SamePath(KeyPath path, AttachEntry.KeyPartValue part) =>
        path.Segments().Select(s => new AttachEntry.Element(s.Text, s.Index)).SequenceEqual(part.Elements);

    /// <summary>
    /// Brief B3c (#171), D5.7 (controller ruling 2026-12-08): whether <paramref name="scalar"/>'s line holds a valid tswap
    /// marker after it, found as <see cref="Markers"/> finds one, whatever its words (<c>:previous</c> and <c>:discarded</c>
    /// included): YAML, a marker comment on the scalar's last line; JSON, the value a marker string with <c>json</c>.
    /// </summary>
    public static bool HoldsMarker(ScannedFile file, ScannedScalar scalar) => MarkerOf(file.Entry, scalar) is not null;

    /// <summary>Brief B5d (#557), decision 3: <see cref="HoldsMarker(ScannedFile, ScannedScalar)"/> over a read entry.</summary>
    internal static bool HoldsMarker(InputEntry entry, ScannedScalar scalar) => MarkerOf(entry, scalar) is not null;

    /// <summary>The marker on <paramref name="scalar"/>'s line (YAML) or in its value (JSON), or null.</summary>
    private static System.Text.RegularExpressions.Match? MarkerOf(InputEntry entry, ScannedScalar scalar)
    {
        var result = entry.Result!;
        if (entry.Format is InputFormat.Yaml && entry.YamlText is { } text)
        {
            var end = Math.Max(scalar.End - 1, scalar.Start);
            var lineEnd = text.IndexOfAny(['\n', '\r'], Math.Min(end, text.Length));
            var line = text[..(lineEnd < 0 ? text.Length : lineEnd)].Count(c => c == '\n') + 1;
            var comment = result.Comments.FirstOrDefault(c => c.Line == line && c.Start >= scalar.End);
            if (comment is not null && Exclusions.YamlMarker.Match(comment.Text) is { Success: true } m)
                return m;
        }
        else if (entry.Format is InputFormat.Json && scalar.Value is { } value && Exclusions.JsonMarker.Match(value) is { Success: true } m
                 && Exclusions.MarkerWords(m).Contains("json"))
        {
            return m;
        }
        return null;
    }

    /// <summary>
    /// B3b D2: each applied entry's verdict at each read file whose real path is the entry's file (ordinal): the design's
    /// reasons in order (<c>not-in-file</c>, <c>not-a-setting-key</c>, <c>never-suggest</c>, <c>no-shape</c>,
    /// <c>no-target</c>), or none. <c>value-changed</c> is not decided here (D3). Empty unless the rules are applied.
    /// </summary>
    internal static IReadOnlyList<AttachVerdict> Verdicts(IReadOnlyList<ExtractItem> items, IReadOnlyList<ScannedFile> files,
        OperatorRules rules, OutputRedaction redaction, IExtractVault vault, IReadOnlyDictionary<object, string>? overrides = null)
    {
        var verdicts = new List<AttachVerdict>();
        if (rules.Status is not OperatorRulesStatus.Applied)
            return verdicts;
        foreach (var entry in rules.Content.AttachSettings)
        {
            var part = AttachEntry.ParseKeyPart(entry.KeyPart);
            if (part is null)
                continue;
            foreach (var file in files.Where(f => f.Read && f.Entry.RealPath == entry.File))
            {
                var scalar = ScalarAt(file, part);
                if (scalar is null)
                {
                    verdicts.Add(new AttachVerdict(entry, file, null, null, [], "not-in-file"));
                    continue;
                }
                var item = items.FirstOrDefault(i => ReferenceEquals(i.Scalar, scalar));
                IReadOnlyList<Target> targets = [];
                // Brief B5d (#557), decision 5: a converted value's reason is given (convert-option, or today's).
                if (overrides is not null && overrides.TryGetValue(scalar, out var given))
                {
                    verdicts.Add(new AttachVerdict(entry, file, item, scalar, targets, given));
                    continue;
                }
                var reason = LocationVerdict(item, scalar, items, redaction, vault)
                    ?? ((targets = AttachTargets(item!, items, redaction, vault)).Count == 0 ? "no-target" : null);
                verdicts.Add(new AttachVerdict(entry, file, item, scalar, targets, reason));
            }
        }
        return verdicts;
    }

    /// <summary>B3b D2: attach-refused notes from every verdict with a reason; would-attach items from the others, in a dry run only.</summary>
    private static void Render(IReadOnlyList<AttachVerdict> verdicts, OutputRedaction redaction, Settings settings, bool realRun)
    {
        foreach (var verdict in verdicts)
        {
            var part = AttachEntry.ParseKeyPart(verdict.Entry.KeyPart)!;
            if (verdict.Reason is null)
            {
                if (realRun)
                    continue;
                var item = verdict.Item!;
                var field = redaction.Judged(AttachFieldName(KeyWords.LastKey(item.Path)!));
                if (field is null)
                    continue;
                foreach (var target in verdict.Targets)
                    settings.WouldAttach.Add(new WouldAttach(item, target.Item, target.Name, field));
                continue;
            }
            if (verdict.Scalar is not { } scalar)
            {
                var path = KeyPath.Root;
                foreach (var e in part.Elements)
                    path = path.Append(e.Key is { } k ? new KeySegment(k, null) : new KeySegment(null, e.Index));
                settings.Notes.Add(new ExtractNote(verdict.File, null, redaction.KeyPath(path), part.Document, part.Ordinal, verdict.Reason, null));
                continue;
            }
            var printable = AttachEntry.LocationReason(verdict.Entry.Location) is null && !redaction.Matches(verdict.Entry.KeyPart);
            settings.Notes.Add(new ExtractNote(verdict.File, scalar.Line, redaction.KeyPath(scalar.Path), scalar.Document, part.Ordinal,
                verdict.Reason, printable ? OutputRedaction.Entry(verdict.Entry.Location.Replace("'", "'\\''")) : null));
        }
    }

    private static int Duplicate(InputEntry entry, ScannedScalar scalar)
    {
        var text = KeyPathText.Canonical(scalar.Path);
        var n = 0;
        foreach (var s in entry.Result!.Scalars)
        {
            if (s.IsKey || s.Document != scalar.Document || KeyPathText.Canonical(s.Path) != text)
                continue;
            n++;
            if (ReferenceEquals(s, scalar))
                return n;
        }
        return n;
    }
}
