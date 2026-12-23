using System.Text.Json;
using System.Text.RegularExpressions;

namespace TswapTests.Extract.Harness.Frozen;

using TswapCore.Extract;

/// <summary>
/// Brief T72b (#171), D6: the value exclusions (the whole value only), the key exclusions, and the marker shape
/// (provisional until B3 swaps in T73's grammar).
/// </summary>
public static class Exclusions
{
    private const RegexOptions Options = RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;

    private static readonly Regex DollarBrace = new(@"\A\$\{[A-Za-z_][A-Za-z0-9_.-]*\}\z", Options);
    private static readonly Regex Template = new(
        @"\A\$?\{\{[ \t]*\.?[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*[ \t]*\}\}\z", Options);
    private static readonly Regex VaultRef = new(@"\Avault:[A-Za-z0-9_./#-]+\z", Options);
    private static readonly Regex RefPlus = new(@"\Aref\+[A-Za-z][A-Za-z0-9+.-]*://\S*\z", Options);

    /// <summary>The marker shape over a YAML comment's text (no <c>#</c>), whole.</summary>
    public static readonly Regex YamlMarker = new(
        @"\A\s*tswap\s*:\s*(?<name>[A-Za-z0-9_-]{1,64})(?<words>(?::[a-z0-9]+)*)\s*\z", Options);

    /// <summary>The marker shape's prefix (without <c>\z</c>), for D4's comment rule.</summary>
    public static readonly Regex YamlMarkerPrefix = new(
        @"\A\s*tswap\s*:\s*(?<name>[A-Za-z0-9_-]{1,64})(?<words>(?::[a-z0-9]+)*)", Options);

    /// <summary>The marker shape with a required leading <c>#</c>, over a JSON string's decoded value.</summary>
    public static readonly Regex JsonMarker = new(
        @"\A#\s*tswap\s*:\s*(?<name>[A-Za-z0-9_-]{1,64})(?<words>(?::[a-z0-9]+)*)\s*\z", Options);

    /// <summary>D6's marker-text row: marker-shaped text anywhere on a line.</summary>
    public static readonly Regex MarkerText = new(@"#\s*tswap\s*:", Options);

    private const string NullTag = "tag:yaml.org,2002:null";
    private const string BoolTag = "tag:yaml.org,2002:bool";

    /// <summary>The words of a marker match (<c>:a:b</c> gives <c>a</c>, <c>b</c>).</summary>
    public static IReadOnlyList<string> MarkerWords(Match marker) =>
        marker.Groups["words"].Value.Split(':', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>Whether a value scalar matches one of D6's value exclusions.</summary>
    public static bool IsValueExclusion(ScannedScalar s)
    {
        if (s.Empty || s.Value is "")
            return true;
        if (s.JsonType is JsonTokenType.True or JsonTokenType.False or JsonTokenType.Null)
            return true;
        if (s.Tag is NullTag or BoolTag or "!!null" or "!!bool")
            return true;
        if (s.Value is not { } value)
            return false;
        if (s.JsonType is null && s.Style is ScannedStyle.Plain && PlainScalarTypes.IsNullOrBool(value))
            return true;
        if (DollarBrace.IsMatch(value) || Template.IsMatch(value) || VaultRef.IsMatch(value) || RefPlus.IsMatch(value))
            return true;
        if (s.JsonType is JsonTokenType.String && JsonMarker.Match(value) is { Success: true } marker
            && MarkerWords(marker).Contains("json"))
            return true;
        return false;
    }

    private static readonly Regex ReferenceShape = new(@"\A[a-z0-9](?:[a-z0-9._-]{0,251}[a-z0-9])?\z", Options);

    /// <summary>
    /// Brief B5b (#557), item 2: a value shaped like the name of a Kubernetes object or of a key in one: lower case letters,
    /// digits, <c>.</c>, <c>_</c> and <c>-</c>, at most 253 characters, each part between those separators all letters or
    /// all digits and at most 24 characters long.
    /// </summary>
    public static bool IsReferenceShaped(string value) =>
        ReferenceShape.IsMatch(value) && ReferenceParts(value).All(p => p.Length <= 24 && (p.All(char.IsAsciiLetter) || p.All(char.IsAsciiDigit)));

    private static string[] ReferenceParts(string value) => value.Split(['-', '.', '_']);

    private static readonly string[] StrongWords = ["password", "passwd", "pwd", "pass", "passphrase", "token"];
    private static readonly string[] SecretKeyWords = [.. StrongWords, "id"];
    private static readonly string[] WeakLastParts = ["secret", "secrets", "tls", "cert", "certs", "creds", "credentials"];

    /// <summary>Brief B5f (#557), item C.3: the weak rule's further last parts, only with words before <c>secret</c>.</summary>
    private static readonly string[] MoreWeakLastParts = ["pem", "token"];

    /// <summary>
    /// Brief B5b (#557), item 2: the two reference silencers (K-only hits only; the caller checks). Strong: the last key ends
    /// in <c>password key</c> (or passwd, pwd, pass, passphrase, token) or in <c>&lt;one of those, or id&gt; secret key</c>,
    /// and the value is reference-shaped. Weak: the last key is <c>secret</c>, or ends in <c>secret</c> after a word that
    /// doesn't make a built-in pair with it, and the value is reference-shaped with two parts or more, the last one of
    /// secret, secrets, tls, cert, certs, creds or credentials.
    /// </summary>
    public static bool IsSecretReference(IReadOnlyList<string> lastKeyWords, string value)
    {
        var n = lastKeyWords.Count;
        if (n == 0 || !IsReferenceShaped(value))
            return false;
        if (n >= 2 && lastKeyWords[^1] == "key"
            && (StrongWords.Contains(lastKeyWords[^2]) || (n >= 3 && lastKeyWords[^2] == "secret" && SecretKeyWords.Contains(lastKeyWords[^3]))))
            return true;
        if (lastKeyWords[^1] != "secret" || (n >= 2 && KeyWords.BuiltInPairs.Contains(lastKeyWords[^2] + " secret")))
            return false;
        var parts = ReferenceParts(value);
        return parts.Length >= 2 && (WeakLastParts.Contains(parts[^1]) || (n >= 2 && MoreWeakLastParts.Contains(parts[^1])));
    }

    private static readonly string[] KeyNameWordsBefore = ["key", "id", "keystore", "truststore"];

    private static readonly string[] FileNameEndings =
        [".json", ".yaml", ".yml", ".key", ".pem", ".crt", ".cert", ".p12", ".pfx", ".jks", ".txt"];

    private static readonly Regex KeyNameCharacters = new(@"\A[A-Za-z0-9._-]{1,253}\z", Options);

    /// <summary>
    /// Brief B5f (#557), item C.2: a key-in-a-Secret name (a K-only silencer; the caller checks). The last key's last word
    /// is <c>key</c>, and either the word before it is <c>key</c>, <c>id</c>, <c>keystore</c> or <c>truststore</c> and the
    /// value is key-name-shaped (<c>accessKeyIdKey: accessKeyId</c>, <c>privateKeyKey: tls.key</c>), or the value is
    /// file-name-shaped (<c>secretKey: thanos.yaml</c>).
    /// </summary>
    public static bool IsKeyInASecretName(IReadOnlyList<string> lastKeyWords, string value)
    {
        var n = lastKeyWords.Count;
        if (n == 0 || lastKeyWords[^1] != "key" || !IsKeyNameShaped(value))
            return false;
        return (n >= 2 && KeyNameWordsBefore.Contains(lastKeyWords[^2])) || IsFileNameShaped(value);
    }

    /// <summary>
    /// Brief B5f (#557), item C.2: ASCII letters, digits, <c>.</c>, <c>_</c> and <c>-</c>, 1 to 253 characters, with at
    /// least one <c>.</c>, <c>_</c> or <c>-</c> or a lower-to-upper camel boundary (<c>accessKeyId</c>; not
    /// <c>supersecret</c>).
    /// </summary>
    public static bool IsKeyNameShaped(string value)
    {
        if (!KeyNameCharacters.IsMatch(value))
            return false;
        if (value.AsSpan().IndexOfAny("._-") >= 0)
            return true;
        for (var i = 1; i < value.Length; i++)
            if (char.IsAsciiLetterLower(value[i - 1]) && char.IsAsciiLetterUpper(value[i]))
                return true;
        return false;
    }

    /// <summary>Brief B5f (#557), item C.2: key-name-shaped and ending in a listed file name ending (ASCII case ignored).</summary>
    public static bool IsFileNameShaped(string value) =>
        IsKeyNameShaped(value) && FileNameEndings.Any(e => value.Length > e.Length && value.EndsWith(e, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Brief B5f (#557), item E: the value is one whole template action, a K-only silencer. Spaces and tabs around it are
    /// allowed (not line breaks), then an optional <c>$</c>, <c>{{</c> (or <c>{{-</c>), the body, and <c>}}</c> (or
    /// <c>-}}</c>). The body, read after the trims and any spaces or tabs, holds no other <c>{{</c> or <c>}}</c> (one action),
    /// no quote character (<c>"</c>, <c>'</c> or a backtick: no string literal) and starts with <c>.</c>, <c>$</c> or a
    /// letter (not a number literal such as <c>{{ 123456 }}</c>).
    /// </summary>
    public static bool IsWholeAction(string value)
    {
        var text = value.AsSpan().Trim(" \t");
        if (text.StartsWith("$"))
            text = text[1..];
        if (!text.StartsWith("{{") || !text.EndsWith("}}") || text.Length < 4)
            return false;
        var body = text[2..^2];
        if (body.StartsWith("-"))
            body = body[1..];
        if (body.EndsWith("-"))
            body = body[..^1];
        body = body.Trim(" \t");
        if (body.Length == 0 || body.Contains("{{", StringComparison.Ordinal) || body.Contains("}}", StringComparison.Ordinal)
            || body.IndexOfAny("\"'`") >= 0)
            return false;
        return body[0] is '.' or '$' || char.IsAsciiLetter(body[0]);
    }

    private static readonly Regex RepeatedPlaceholder = new(@"\A(?:X{4,}|x{4,})\z", Options);

    /// <summary>Owner decision 2026-12-15 (GLM M1 on B5e): one or more of <c>* . # ? - _</c>, any mix, any length.</summary>
    private static readonly Regex PunctuationPlaceholder = new(@"\A[*.#?_-]+\z", Options);
    private static readonly Regex AngledPlaceholder = new(@"\A<[A-Za-z][A-Za-z _-]{0,60}>\z", Options);
    private static readonly Regex YourPlaceholder = new(@"\A(?:(?:your|Your|YOUR)[-_ ]|(?:your|Your)[A-Z])", Options);

    private static readonly string[] PlaceholderWords =
        ["changeme", "changeit", "replaceme", "todo", "tbd", "fixme", "placeholder", "redacted", "notset"];

    private static readonly string[] ConfigurationWords =
    [
        "none", "required", "optional", "disabled", "enabled", "plain",
        "basic", "bearer", "digest", "oauth", "oauth2", "oidc", "ldap", "saml", "kerberos", "ntlm", "jwt", "md5", "scram-sha-256",
        "scram-sha-1", "trust", "peer", "ident", "cert", "tls", "ssl", "mtls", "anonymous",
        "internal", "external", "default", "auto", "local", "any", "all",
    ];

    private static readonly string[] QuantityWords =
    [
        "num", "number", "max", "min", "size", "limit", "length", "len", "age", "retries", "attempts", "bits", "rounds", "iterations",
        "cost", "workers", "threads", "capacity",
        // Brief B5f (#557), item D.2.
        "expiration", "duration", "period", "delay", "seconds",
    ];

    private const string DurationUnit = @"(?:[Ss]econd|[Mm]inute|[Hh]our|[Dd]ay|[Ww]eek|[Mm]onth|[Yy]ear)s?";
    private const string DurationPair = @"[0-9]+(?:\.[0-9]+)?[ ]*" + DurationUnit;

    /// <summary>
    /// Brief B5f (#557), item D.1: a number and a time unit word, then optionally further pairs joined by spaces,
    /// <c>,</c> or <c>and</c> (<c>1 hour and 30 minutes</c>); or the compact form (<c>30s</c>, <c>1h30m</c>, <c>500ms</c>).
    /// </summary>
    private static readonly Regex DurationText = new(
        @"\A(?:" + DurationPair + @"(?:(?:[ ]*,[ ]*|[ ]+and[ ]+|[ ]+)" + DurationPair + @")*|(?:[0-9]+(?:ms|s|m|h|d))+)\z", Options);

    /// <summary>Brief B5f (#557), item D.1: the whole value is a duration (a K-only silencer; the caller checks).</summary>
    public static bool IsDuration(string value) => DurationText.IsMatch(value);

    private static readonly string[] BooleanWords = ["true", "false", "yes", "no", "on", "off"];

    /// <summary>
    /// Brief B5f (#557), item D.3: a quoted boolean word, in any case (a YAML single- or double-quoted scalar, or a JSON
    /// string): a K-only silencer, as an unquoted boolean is a value exclusion.
    /// </summary>
    public static bool IsQuotedBoolean(ScannedScalar s) =>
        s.Value is { } value && (s.JsonType is JsonTokenType.String || (s.JsonType is null && s.Style is ScannedStyle.SingleQuoted or ScannedStyle.DoubleQuoted))
        && BooleanWords.Any(w => w.Equals(value, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Brief B5b (#557), item 5: the whole value, untrimmed, is a placeholder: <c>X</c> or <c>x</c> repeated at least four
    /// times; (owner decision 2026-12-15) one or more of <c>* . # ? - _</c> in any mix; <c>&lt;</c> a letter and up to 60 of <c>[A-Za-z _-]</c> <c>&gt;</c>; at most 64 of <c>[A-Za-z _-]</c>
    /// starting <c>your</c>/<c>Your</c>/<c>YOUR</c> and <c>-</c>, <c>_</c> or a space, or <c>your</c>/<c>Your</c> and an
    /// upper-case letter; (brief B5f, item F) upper-case letters and <c>_</c> wrapped in <c>_</c>, <c>%</c> or <c>@</c>
    /// (<see cref="IsWrappedPlaceholder"/>); or a placeholder word, ignoring case once <c>-</c>, <c>_</c> and spaces are
    /// removed.
    /// </summary>
    public static bool IsPlaceholder(string value)
    {
        if (RepeatedPlaceholder.IsMatch(value) || PunctuationPlaceholder.IsMatch(value) || AngledPlaceholder.IsMatch(value))
            return true;
        if (value.Length <= 64 && value.All(c => char.IsAsciiLetter(c) || c is ' ' or '_' or '-') && YourPlaceholder.IsMatch(value))
            return true;
        if (IsWrappedPlaceholder(value))
            return true;
        var bare = value.Replace("-", "").Replace("_", "").Replace(" ", "");
        return PlaceholderWords.Any(w => w.Equals(bare, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Brief B5f (#557), item F: an inner text of upper-case ASCII letters and <c>_</c>, at least two letters and no digits,
    /// wrapped in one or more <c>_</c> on both sides (<c>_PASSWORD_</c>, <c>__DB_PASS__</c>), or in one <c>%</c> or one
    /// <c>@</c> on both sides (<c>%PASSWORD%</c>, <c>@PASSWORD@</c>).
    /// </summary>
    private static bool IsWrappedPlaceholder(string value)
    {
        if (value.Length < 4 || value[0] != value[^1] || value[0] is not ('_' or '%' or '@'))
            return false;
        var inner = value.AsSpan(1, value.Length - 2);
        if (value[0] == '_')
            inner = inner.Trim('_');
        var letters = 0;
        foreach (var c in inner)
        {
            if (c is >= 'A' and <= 'Z')
                letters++;
            else if (c != '_')
                return false;
        }
        return letters >= 2;
    }

    /// <summary>Brief B5b (#557), item 5: the whole value, ignoring case, is a configuration word.</summary>
    public static bool IsConfigurationWord(string value) =>
        ConfigurationWords.Any(w => w.Equals(value, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Brief B5b (#557), item 5: a count: a JSON number or a YAML plain scalar typed as a number, under a last key that has
    /// a quantity word and whose last word is not a setting word (those are item 1's). Brief B6c (#580), item 1: the
    /// setting-word exit applies only where the setting rule can apply to the path: under a PIN word or a capability word
    /// (<see cref="SettingShapes.IsSetting"/> is off there) a number under a quantity word is a count.
    /// </summary>
    public static bool IsCount(ScannedScalar s, IReadOnlyList<string> lastKeyWords)
    {
        if (s.Value is not { } value || lastKeyWords.Count == 0 || !lastKeyWords.Any(QuantityWords.Contains))
            return false;
        if (SettingShapes.IsSettingKey(lastKeyWords) && !SettingShapes.HasPinWord(s.Path) && !CapabilityUrls.HasCapabilityWord(s.Path))
            return false;
        if (s.JsonType is { } type)
            return type is JsonTokenType.Number;
        return s.Style is ScannedStyle.Plain && PlainScalarTypes.IsTyped(value) && !PlainScalarTypes.IsNullOrBool(value);
    }

    private static readonly string[] BuiltInLastWords =
    [
        "name", "ref", "file", "path", "method", "scheme", "provider", "prefix",
        // Brief B5f (#557), item C.1: words that name a kind of thing.
        "class", "selector", "namespace", "template",
        // Brief B5f (#557), item D.4.
        "role", "roles",
    ];

    /// <summary>
    /// The built-in key exclusion: the last key has the word <c>existing</c>, or its last word is name, ref, file, path,
    /// (brief B5b, #557, item 2) method, scheme, provider or prefix, or (brief B5f, #557, items C.1 and D.4) class,
    /// selector, namespace, template, role or roles.
    /// </summary>
    public static bool IsBuiltInKeyExclusion(IReadOnlyList<string> lastKeyWords) =>
        lastKeyWords.Contains("existing") || (lastKeyWords.Count > 0 && BuiltInLastWords.Contains(lastKeyWords[^1]));

    /// <summary>
    /// Brief B5g (#557), item 0: what makes <see cref="IsBuiltInKeyExclusion"/> true: <c>existing</c> (a word anywhere) or
    /// the last word; null when it is false. Key text: printed only through the key-path redaction.
    /// </summary>
    public static (string Word, bool LastWord)? BuiltInExclusionWord(IReadOnlyList<string> lastKeyWords) =>
        lastKeyWords.Contains("existing") ? ("existing", false)
        : lastKeyWords.Count > 0 && BuiltInLastWords.Contains(lastKeyWords[^1]) ? (lastKeyWords[^1], true)
        : null;

    /// <summary>
    /// Brief B5g (#557), item 0: the first word or pair of the last key that equals an <c>exclude_keys</c> entry, or null.
    /// Key text: printed only through the key-path redaction.
    /// </summary>
    public static string? OperatorExclusionWord(IReadOnlyList<string> lastKeyWords, IReadOnlyCollection<string> excludeKeys)
    {
        for (var i = 0; i < lastKeyWords.Count; i++)
        {
            if (excludeKeys.Contains(lastKeyWords[i]))
                return lastKeyWords[i];
            if (i + 1 < lastKeyWords.Count && excludeKeys.Contains(lastKeyWords[i] + " " + lastKeyWords[i + 1]))
                return lastKeyWords[i] + " " + lastKeyWords[i + 1];
        }
        return null;
    }

    /// <summary>The operator's: a word or two consecutive words of the last key equal an <c>exclude_keys</c> entry.</summary>
    public static bool IsOperatorKeyExclusion(IReadOnlyList<string> lastKeyWords, IReadOnlyCollection<string> excludeKeys) =>
        excludeKeys.Count > 0 && KeyWords.HasWordOrPair(lastKeyWords, excludeKeys);
}
