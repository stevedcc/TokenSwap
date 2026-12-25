using System.Text.RegularExpressions;

namespace TswapCore.Extract;

/// <summary>
/// Whether a value is a setting rather than a secret (brief T72b D10, brief B5b item 1): the setting words, the shapes and
/// the item-local causes against it. The shape half of what was <c>SettingShapes</c> (stage B of
/// docs/design/2026-12-secretlocator-plan.md, cut B1): it reads a value and its key path only, never the run or the vault.
/// </summary>
public static class SettingValues
{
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
        IsSettingKey(lastKeyWords) && Shape(value, lastKeyWords) is not null && !ValueShapes.LooksRandom(value)
        && !HasPinWord(path) && !CapabilityUrls.HasCapabilityWord(path);

    internal static bool HasPinWord(KeyPath path) =>
        path.Segments().Any(s => s.Text is { } t && KeyWords.Words(t).Any(w => PinWords.Any(w.StartsWith)));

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
}
