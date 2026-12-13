using System.Text.Json;
using System.Text.RegularExpressions;

namespace TswapCore.Extract;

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
        return parts.Length >= 2 && WeakLastParts.Contains(parts[^1]);
    }

    private static readonly string[] BuiltInLastWords = ["name", "ref", "file", "path", "method", "scheme", "provider", "prefix"];

    /// <summary>
    /// The built-in key exclusion: the last key has the word <c>existing</c>, or its last word is name, ref, file, path, or
    /// (brief B5b, #557, item 2) method, scheme, provider or prefix.
    /// </summary>
    public static bool IsBuiltInKeyExclusion(IReadOnlyList<string> lastKeyWords) =>
        lastKeyWords.Contains("existing") || (lastKeyWords.Count > 0 && BuiltInLastWords.Contains(lastKeyWords[^1]));

    /// <summary>The operator's: a word or two consecutive words of the last key equal an <c>exclude_keys</c> entry.</summary>
    public static bool IsOperatorKeyExclusion(IReadOnlyList<string> lastKeyWords, IReadOnlyCollection<string> excludeKeys) =>
        excludeKeys.Count > 0 && KeyWords.HasWordOrPair(lastKeyWords, excludeKeys);
}
