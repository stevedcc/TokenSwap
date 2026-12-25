using System.Buffers;
using System.Text;
using System.Text.RegularExpressions;

namespace TswapCore.Extract;

/// <summary>One V match in a text: the whole matched text and its secret-bearing part (D7's comment matches).</summary>
public readonly record struct ShapeMatch(int Start, int End, int SecretStart, int SecretEnd)
{
    public override string ToString() => $"ShapeMatch([{Start},{End}), secret [{SecretStart},{SecretEnd}))";
}

/// <summary>A copy of a text made by one of D4's decoders, with each character's offset in the original.</summary>
public sealed record DecodedCopy(string Text, int[] Map)
{
    /// <summary>The original text's span that <c>[start, end)</c> of this copy was decoded from.</summary>
    /// A match whose last character was decoded from a percent-escape run that goes on past it (every character of a run
    /// maps to the run's start) ends where that run ends, so no escape that decoded part of it is left out (PR #521
    /// review: GLM r1 M-1, MiMo r2 Important 1).
    public (int Start, int End) Original(int start, int end)
    {
        var (s, e) = (Map[start], Map[end]);
        if (end > start && Map[end] == Map[end - 1])
        {
            var run = Map[end - 1];
            var k = end;
            // The map's last entry is the original's length, past every run, so the walk always stops.
            while (Map[k] == run)
                k++;
            e = Map[k];
        }
        return (s, e);
    }

    public override string ToString() => $"DecodedCopy(length {Text.Length})";
}

/// <summary>
/// Brief T72b (#171), D4: V, the value shapes (whatever the key), and entropy. Fail-closed boundaries: no shape has a
/// right-hand boundary, and only <c>sk-</c> and <c>hf_</c> take a left one (not preceded by an ASCII letter or digit),
/// checked in code. Every regular expression is <see cref="RegexOptions.NonBacktracking"/>.
/// </summary>
public static class ValueShapes
{
    /// <summary>The fewest characters a value needs to look random (<see cref="LooksRandom"/>).</summary>
    public const int RandomMinLength = 20;

    // The base64 and base64url alphabets together; the hex digits are part of them.
    private static readonly SearchValues<char> RandomAlphabet =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-");

    /// <summary>
    /// The value looks like a generated secret: at least <see cref="RandomMinLength"/> characters, every one of the base64
    /// or base64url alphabet (which holds the hex digits too), so no space.
    /// </summary>
    public static bool LooksRandom(string value) =>
        value.Length >= RandomMinLength && !value.AsSpan().ContainsAnyExcept(RandomAlphabet);

    private const RegexOptions Options = RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;

    /// <summary>D4's vendor prefixes that take no boundary.</summary>
    public static readonly IReadOnlyList<string> VendorPrefixes =
    [
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "glrt-", "sk_live_", "sk_test_", "rk_live_", "xoxb-",
        "xoxp-", "xoxa-", "xoxs-", "xoxe-", "npm_", "shpat_", "AIza",
    ];

    private static readonly Regex Jwt = new(@"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", Options);
    private static readonly Regex Aws = new(@"(?:AKIA|ASIA)[0-9A-Z]{16,}", Options);
    private static readonly Regex Scheme = new(@"[A-Za-z][A-Za-z0-9+.-]*://", Options);
    private static readonly Regex BuiltInVendor = VendorRegex([]);
    private static readonly Dictionary<string, Regex> OperatorVendor = new(StringComparer.Ordinal);
    private static readonly Lock OperatorVendorLock = new();

    private static Regex VendorRegex(IReadOnlyList<string> extra) =>
        new("(?:" + string.Join('|', VendorPrefixes.Concat(extra).Select(Regex.Escape)) + ")[A-Za-z0-9_-]{8,}", Options);

    private static Regex Vendor(IReadOnlyList<string> operatorPrefixes)
    {
        if (operatorPrefixes.Count == 0)
            return BuiltInVendor;
        var key = string.Join('\n', operatorPrefixes);
        lock (OperatorVendorLock)
        {
            if (!OperatorVendor.TryGetValue(key, out var regex))
                OperatorVendor[key] = regex = VendorRegex(operatorPrefixes);
            return regex;
        }
    }

    /// <summary>The whole names the assignment rule matches, compared ignoring case with `-` read as `_`.</summary>
    private static readonly HashSet<string> AssignmentNames = new(StringComparer.Ordinal)
    {
        "access_token", "refresh_token", "id_token", "security_token", "client_secret", "api_key", "x_api_key", "private_key",
        "secret_key", "access_key", "sig", "signature", "x_amz_signature", "x_amz_security_token", "x_goog_signature",
        // Ruling (implementer, Task 2): Azure's connection-string `AccountKey=`, so Task 2's JSONC `// AccountKey=abc` row
        // has a producer (fail-closed: it only adds a name).
        "account_key", "accountkey",
    };

    // ------------------------------------------------------------------ copies

    /// <summary>D4's three copies of a value: itself, percent-decoded once, and without format characters.</summary>
    public static IReadOnlyList<DecodedCopy> Copies(string value)
    {
        var identity = new DecodedCopy(value, Enumerable.Range(0, value.Length + 1).ToArray());
        return [identity, PercentDecodeOnce(value), WithoutFormatCharacters(value)];
    }

    /// <summary>Each `%` and two hex digits read as a byte, the bytes as UTF-8 with replacement; an invalid `%` stays.</summary>
    public static DecodedCopy PercentDecodeOnce(string text)
    {
        // Runs of bytes are decoded together, so a multi-byte sequence spelt in percent escapes decodes to its character.
        var output = new StringBuilder(text.Length);
        var map = new List<int>(text.Length + 1);
        var i = 0;
        while (i < text.Length)
        {
            if (IsEscape(text, i))
            {
                var start = i;
                var bytes = new List<byte>();
                var offsets = new List<int>();
                while (IsEscape(text, i))
                {
                    offsets.Add(i);
                    bytes.Add(Convert.ToByte(text.Substring(i + 1, 2), 16));
                    i += 3;
                }
                var decoded = Encoding.UTF8.GetString(bytes.ToArray());
                // Each decoded character maps back to the start of the run (a run is short; the whole run is kept).
                foreach (var ch in decoded)
                {
                    output.Append(ch);
                    map.Add(start);
                }
                continue;
            }
            output.Append(text[i]);
            map.Add(i);
            i++;
        }
        map.Add(text.Length);
        // A character decoded from a run spans the whole run: its end is the next character's start.
        return new DecodedCopy(output.ToString(), map.ToArray());
    }

    private static bool IsEscape(string text, int i) =>
        i + 2 < text.Length && text[i] == '%' && Uri.IsHexDigit(text[i + 1]) && Uri.IsHexDigit(text[i + 2]);

    /// <summary>Every Unicode format character (category Cf) removed.</summary>
    public static DecodedCopy WithoutFormatCharacters(string text)
    {
        var output = new StringBuilder(text.Length);
        var map = new List<int>(text.Length + 1);
        for (var i = 0; i < text.Length;)
        {
            Rune.DecodeFromUtf16(text.AsSpan(i), out var rune, out var width);
            if (Rune.GetUnicodeCategory(rune) != System.Globalization.UnicodeCategory.Format)
            {
                for (var k = 0; k < width; k++)
                {
                    output.Append(text[i + k]);
                    map.Add(i + k);
                }
            }
            i += width;
        }
        map.Add(text.Length);
        return new DecodedCopy(output.ToString(), map.ToArray());
    }

    // ------------------------------------------------------------------ V

    private static readonly Regex ConnectionPassword =
        new(@"(?:\A|;)[ \t]*(?:password|pwd|accountkey|sharedaccesskey)[ \t]*=", Options | RegexOptions.IgnoreCase);

    /// <summary>
    /// Brief B3a (#171), D6: a new secret's built-in <c>kind</c> from its value, the first that applies: <c>private-key</c>
    /// (PEM), <c>connection-string</c> (a <c>;</c>-separated connection string with a password, or a URL with a password in
    /// its user info), <c>token</c> (a JWT or a built-in vendor prefix); null for none. An operator prefix never sets it.
    /// </summary>
    public static string? BuiltInKind(string value)
    {
        var shapes = new List<ShapeMatch>();
        Pem(value, shapes);
        if (shapes.Count > 0 || IsBase64Pem(value))
            return "private-key";
        UrlPasswords(value, shapes);
        if (shapes.Count > 0 || (value.Contains(';') && ConnectionPassword.IsMatch(value)))
            return "connection-string";
        BoundaryPrefix(value, "sk-", shapes);
        BoundaryPrefix(value, "hf_", shapes);
        if (shapes.Count > 0 || Jwt.IsMatch(value) || BuiltInVendor.IsMatch(value) || Aws.IsMatch(value))
            return "token";
        return null;
    }

    /// <summary>V over D4's three copies of <paramref name="value"/>.</summary>
    public static bool Hits(string value, IReadOnlyList<string> operatorPrefixes) =>
        Copies(value).Any(c => Matches(c.Text, operatorPrefixes).Count > 0);

    /// <summary>
    /// Brief B5b (#557), item 6: V of a value scalar: <see cref="Hits"/>, or the base64 PEM view (<see cref="IsBase64Pem"/>),
    /// which comments and keys don't get.
    /// </summary>
    public static bool HitsValue(string value, IReadOnlyList<string> operatorPrefixes) =>
        Hits(value, operatorPrefixes) || IsBase64Pem(value);

    private static readonly Regex Base64View = new(@"\A[A-Za-z0-9+/_-]+={0,2}\z", Options);
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// Brief B5b (#557), item 6: the whole value is 40 or more characters of standard or URL-safe base64 (not both: a
    /// <c>+</c> or <c>/</c> with a <c>-</c> or <c>_</c> is refused), padding optional but correct when present, no length
    /// of 1 modulo 4, and it decodes to valid UTF-8 in which a PEM private key is found.
    /// </summary>
    public static bool IsBase64Pem(string value)
    {
        // GLM final review I2: 40 characters or more, the padding included.
        if (value.Length < 40 || !Base64View.IsMatch(value))
            return false;
        var body = value.TrimEnd('=');
        if ((body.Contains('+') || body.Contains('/')) && (body.Contains('-') || body.Contains('_')))
            return false;
        if (body.Length % 4 == 1 || (body.Length < value.Length && value.Length % 4 != 0))
            return false;
        var standard = body.Replace('-', '+').Replace('_', '/');
        standard = standard.PadRight(standard.Length + (4 - standard.Length % 4) % 4, '=');
        var bytes = new byte[standard.Length / 4 * 3];
        if (!Convert.TryFromBase64String(standard, bytes, out var written))
            return false;
        string text;
        try
        {
            text = StrictUtf8.GetString(bytes, 0, written);
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
        var matches = new List<ShapeMatch>();
        Pem(text, matches);
        return matches.Count > 0;
    }

    /// <summary>Every V match in one text, in order of start.</summary>
    /// <remarks>
    /// Brief B5b (#557), GLM final review C1: <paramref name="includePem"/> false leaves out the PEM private-key matcher
    /// only, so a caller can tell whether anything else matches.
    /// </remarks>
    public static IReadOnlyList<ShapeMatch> Matches(string text, IReadOnlyList<string> operatorPrefixes, bool includePem = true)
    {
        var matches = new List<ShapeMatch>();
        if (includePem)
            Pem(text, matches);
        foreach (Match m in Jwt.Matches(text))
            matches.Add(new ShapeMatch(m.Index, m.Index + m.Length, m.Index, m.Index + m.Length));
        foreach (Match m in Vendor(operatorPrefixes).Matches(text))
            matches.Add(new ShapeMatch(m.Index, m.Index + m.Length, m.Index, m.Index + m.Length));
        BoundaryPrefix(text, "sk-", matches);
        BoundaryPrefix(text, "hf_", matches);
        foreach (Match m in Aws.Matches(text))
            matches.Add(new ShapeMatch(m.Index, m.Index + m.Length, m.Index, m.Index + m.Length));
        UrlPasswords(text, matches);
        Assignments(text, matches);
        matches.Sort((a, b) => a.Start.CompareTo(b.Start));
        return matches;
    }

    private static bool IsTokenChar(char c) => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-';

    private static bool IsAsciiLetterOrDigit(char c) => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9';

    /// <summary><c>sk-</c> or <c>hf_</c> not preceded by an ASCII letter or digit, then at least 8 of <c>[A-Za-z0-9_-]</c>.</summary>
    private static void BoundaryPrefix(string text, string prefix, List<ShapeMatch> matches)
    {
        for (var at = text.IndexOf(prefix, StringComparison.Ordinal); at >= 0; at = text.IndexOf(prefix, at + 1, StringComparison.Ordinal))
        {
            if (at > 0 && IsAsciiLetterOrDigit(text[at - 1]))
                continue;
            var end = at + prefix.Length;
            while (end < text.Length && IsTokenChar(text[end]))
                end++;
            if (end - at - prefix.Length >= 8)
                matches.Add(new ShapeMatch(at, end, at, end));
        }
    }

    /// <summary>A line holding <c>-----BEGIN </c> whose text up to the next <c>-----</c> holds <c>PRIVATE KEY</c>.</summary>
    private static void Pem(string text, List<ShapeMatch> matches)
    {
        var lineStart = 0;
        while (lineStart <= text.Length)
        {
            var lineEnd = text.IndexOfAny(['\r', '\n'], lineStart);
            if (lineEnd < 0)
                lineEnd = text.Length;
            var line = text.AsSpan(lineStart, lineEnd - lineStart);
            var begin = line.IndexOf("-----BEGIN ", StringComparison.Ordinal);
            if (begin >= 0)
            {
                var rest = line[(begin + 11)..];
                var close = rest.IndexOf("-----", StringComparison.Ordinal);
                var label = close >= 0 ? rest[..close] : rest;
                if (label.Contains("PRIVATE KEY", StringComparison.Ordinal))
                    matches.Add(new ShapeMatch(0, text.Length, 0, text.Length));
            }
            if (lineEnd >= text.Length)
                break;
            lineStart = lineEnd + (text[lineEnd] == '\r' && lineEnd + 1 < text.Length && text[lineEnd + 1] == '\n' ? 2 : 1);
        }
    }

    /// <summary>A URL whose authority holds an <c>@</c>, the part before the last <c>@</c> holding a <c>:</c> and a character after it.</summary>
    private static void UrlPasswords(string text, List<ShapeMatch> matches)
    {
        foreach (Match m in Scheme.Matches(text))
        {
            var authorityStart = m.Index + m.Length;
            var authorityEnd = text.IndexOfAny(['/', '?', '#'], authorityStart);
            if (authorityEnd < 0)
                authorityEnd = text.Length;
            var at = text.LastIndexOf('@', authorityEnd - 1, authorityEnd - authorityStart);
            if (authorityEnd == authorityStart || at < 0)
                continue;
            var colon = text.IndexOf(':', authorityStart, at - authorityStart);
            if (colon < 0 || colon + 1 >= at)
                continue;
            matches.Add(new ShapeMatch(m.Index, authorityEnd, colon + 1, at));
        }
    }

    private const string NameLeaders = ";&?,\"'([{|<:.";

    /// <summary>D4's assignment rule: <c>NAME=</c> with a non-empty value, NAME matched against built-in words only.</summary>
    private static void Assignments(string text, List<ShapeMatch> matches)
    {
        for (var eq = text.IndexOf('='); eq >= 0; eq = text.IndexOf('=', eq + 1))
        {
            var nameStart = eq;
            while (nameStart > 0 && IsTokenChar(text[nameStart - 1]))
                nameStart--;
            if (nameStart == eq)
                continue;
            if (nameStart > 0 && !char.IsWhiteSpace(text[nameStart - 1]) && !NameLeaders.Contains(text[nameStart - 1]))
                continue;
            var name = text[nameStart..eq].TrimStart('-');
            var (valueStart, valueEnd, wholeEnd) = AssignmentValue(text, eq + 1);
            if (valueEnd <= valueStart || name.Length == 0)
                continue;
            if (!AssignmentNameMatches(name, valueEnd - valueStart))
                continue;
            matches.Add(new ShapeMatch(nameStart, wholeEnd, valueStart, valueEnd));
        }
    }

    /// <summary>After the `=`, spaces and tabs skipped; a quoted value runs to the same quote (or the end); else to `;`, `&amp;`, white space or the end.</summary>
    private static (int Start, int End, int WholeEnd) AssignmentValue(string text, int from)
    {
        var i = from;
        while (i < text.Length && text[i] is ' ' or '\t')
            i++;
        if (i < text.Length && text[i] is '"' or '\'')
        {
            var quote = text[i];
            var close = text.IndexOf(quote, i + 1);
            return close < 0 ? (i + 1, text.Length, text.Length) : (i + 1, close, close + 1);
        }
        var end = i;
        while (end < text.Length && text[end] is not (';' or '&') && !char.IsWhiteSpace(text[end]))
            end++;
        return (i, end, end);
    }

    private static bool AssignmentNameMatches(string name, int valueLength)
    {
        var normal = name.ToLowerInvariant().Replace('-', '_');
        if (normal == "key")
            return valueLength >= 20;
        if (AssignmentNames.Contains(normal) || KeyWords.BuiltInWords.Contains(normal))
            return true;
        var last = normal.Split('_', StringSplitOptions.RemoveEmptyEntries) is { Length: > 0 } parts ? parts[^1] : "";
        return KeyWords.BuiltInWords.Contains(last);
    }

    // ------------------------------------------------------------------ entropy

    private static readonly string[] HashWords = ["sha", "hash", "integrity", "digest", "checksum", "commit", "revision", "etag"];
    private static readonly Regex PureHex = new(@"\A[0-9A-Fa-f]+(?:-[0-9A-Fa-f]+)*\z", Options);

    /// <summary>
    /// D4's entropy: at least 20 code points, no white space, a letter and a digit, none of `/`, `.`, `:`, and a Shannon
    /// entropy over its code points of at least 3.5 bits; pure hex is no hit under a hash word.
    /// </summary>
    public static bool Entropy(string text, IReadOnlyList<string> lastKeyWords)
    {
        var runes = text.EnumerateRunes().ToArray();
        if (runes.Length < 20)
            return false;
        bool letter = false, digit = false;
        foreach (var r in runes)
        {
            if (Rune.IsWhiteSpace(r) || r.Value is '/' or '.' or ':')
                return false;
            letter |= Rune.IsLetter(r);
            digit |= Rune.IsDigit(r);
        }
        if (!letter || !digit)
            return false;
        if (PureHex.IsMatch(text) && lastKeyWords.Any(w => HashWords.Contains(w)))
            return false;
        var bits = runes.GroupBy(r => r.Value)
            .Select(g => (double)g.Count() / runes.Length)
            .Sum(p => -p * Math.Log2(p));
        return bits >= 3.5;
    }
}
