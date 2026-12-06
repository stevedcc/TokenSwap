using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace TswapCore;

/// <summary>Brief T75 (#496): a file <c>tocomment</c> refuses. <see cref="Format"/> is "JSON" or "XML".</summary>
public sealed record CommentlessFile(string Format, string Reason);

/// <summary>
/// Brief T75 (#496): recognises files whose format has no '#' comments (JSON and its kin, XML and HTML), where a
/// <c># tswap:</c> marker would break the file. Parser-first: the rules follow what reads those files (RFC 8259, JSONC,
/// JSON5, RFC 7464, XML 1.0) and fail closed; docs/briefs/t75-tocomment-json.md, "The rule", gives the reasoning.
/// </summary>
public static partial class CommentlessFiles
{
    private static readonly string[] JsonParts = ["json", "jsonc", "json5", "jsonl", "ndjson", "json-seq"];

    private static readonly string[] XmlParts =
        ["xml", "xsd", "xsl", "xslt", "dtd", "xaml", "csproj", "fsproj", "vbproj", "vcxproj", "props", "targets", "nuspec", "resx", "plist", "svg"];

    private static readonly JsonDocumentOptions ParseOptions =
        new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    /// <summary>
    /// A TOML or INI table header that closes a JSON-family array on its own line if it is one: no bracket or brace in
    /// the key, no <c>//</c> or <c>/*</c>, quotes only as closed strings without <c>\</c>, as many closing brackets as
    /// opening ones.
    /// </summary>
    [GeneratedRegex("""^\[(\[)?(?:[^\[\]{}/"'\r\n]|/(?![/*])|"[^\[\]{}\\"\r\n]*"|'[^\[\]{}\\'\r\n]*')+\](?(1)\])[ \t]*(?:[#;].*)?$""")]
    private static partial Regex TableHeader();

    /// <summary>
    /// By the file name (never its folders): the first part after the first '.' that names a JSON or XML format, unless the
    /// name ends in .yaml or .yml; <c>config</c> counts only as the last part. Null: <c>tocomment</c> may process it.
    /// </summary>
    public static CommentlessFile? ByName(string path)
    {
        var parts = Path.GetFileName(path).Split('.');
        if (parts.Length < 2 || IsYaml(parts[^1]))
            return null;
        for (var n = 1; n < parts.Length; n++)
        {
            var part = parts[n];
            if (JsonParts.Contains(part, StringComparer.OrdinalIgnoreCase))
                return new CommentlessFile("JSON", $"its name has '.{part}'");
            if (XmlParts.Contains(part, StringComparer.OrdinalIgnoreCase)
                || (n == parts.Length - 1 && part.Equals("config", StringComparison.OrdinalIgnoreCase)))
                return new CommentlessFile("XML", $"its name has '.{part}'");
        }
        return null;
    }

    /// <summary>
    /// By the start of the content, after white space and <c>//</c> and <c>/* */</c> comments: JSON for U+001E, <c>{</c>
    /// (not a template tag) or <c>[</c> (not a template tag, nor a TOML/INI table header line in a file that isn't JSON),
    /// except under a .yaml or .yml name; XML for <c>&lt;</c> and an XML start, under any name. Null: <c>tocomment</c> may
    /// process it.
    /// </summary>
    public static CommentlessFile? ByContent(string path, string content)
    {
        var i = SkipInsignificant(content);
        if (i == content.Length)
            return null;
        var next = i + 1 < content.Length ? content[i + 1] : (char?)null;
        var yaml = HasYamlLastPart(path);

        switch (content[i])
        {
            case '\u001E':
                return yaml ? null : new CommentlessFile("JSON", "its content starts with a record separator (U+001E)");
            case '{':
                return yaml || next is '{' or '%' or '#' ? null : new CommentlessFile("JSON", "its content starts with '{'");
            case '[':
                if (yaml || next is '%')
                    return null;
                var text = content[i..];
                var lineEnd = text.AsSpan().IndexOfAny('\r', '\n');
                var line = lineEnd < 0 ? text : text[..lineEnd];
                return TableHeader().IsMatch(line) && !ParsesAsJson(text)
                    ? null
                    : new CommentlessFile("JSON", "its content starts with '['");
            case '<':
                return StartsXml(content, i + 1) ? new CommentlessFile("XML", "its content starts with '<'") : null;
            default:
                return null;
        }
    }

    /// <summary>The index of the first character that is not JSON5 white space or inside a <c>//</c> or <c>/* */</c> comment.</summary>
    private static int SkipInsignificant(string s)
    {
        var i = 0;
        while (i < s.Length)
        {
            if (IsWhiteSpace(s[i]))
                i++;
            else if (s[i] == '/' && i + 1 < s.Length && s[i + 1] == '/')
            {
                i += 2;
                while (i < s.Length && !IsLineTerminator(s[i]))
                    i++;
            }
            else if (s[i] == '/' && i + 1 < s.Length && s[i + 1] == '*')
            {
                // From two characters after "/*", so "/*/" stays open, as JSON5 reads it.
                var end = s.IndexOf("*/", i + 2, StringComparison.Ordinal);
                i = end < 0 ? s.Length : end + 2;
            }
            else
                break;
        }
        return i;
    }

    // JSON5's white space, exactly (not char.IsWhiteSpace, which also takes U+0085).
    private static bool IsWhiteSpace(char ch) =>
        ch is '\uFEFF' or '\t' or '\u000B' or '\f' || IsLineTerminator(ch)
        || char.GetUnicodeCategory(ch) == UnicodeCategory.SpaceSeparator;

    // ECMAScript's line terminators, which end a JSON5 "//" comment.
    private static bool IsLineTerminator(char ch) => ch is '\r' or '\n' or '\u2028' or '\u2029';

    // Given the text from the first significant character on, so no U+FEFF or comment the skip passed reaches the parser.
    private static bool ParsesAsJson(string text)
    {
        try
        {
            using var document = JsonDocument.Parse(text, ParseOptions);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>Whether the text after a '&lt;' at <paramref name="at"/> starts an XML document (HTML included).</summary>
    private static bool StartsXml(string s, int at)
    {
        if (at >= s.Length)
            return false;
        var e = at + 1 < s.Length ? s[at + 1] : (char?)null;
        return s[at] switch
        {
            // A processing instruction, except a PHP open tag as PHP's lexer reads one: "<?php" and white space or the end.
            '?' => e is { } name && IsNameStart(name) && !IsPhpOpenTag(s, at),
            // <!DOCTYPE and the other declarations, <!-- and <![CDATA[.
            '!' => e is { } f && (char.IsLetter(f) || f == '[' || (f == '-' && at + 2 < s.Length && s[at + 2] == '-')),
            var d => IsNameStart(d),
        };
    }

    private static bool IsPhpOpenTag(string s, int at) =>
        s.AsSpan(at).StartsWith("?php", StringComparison.OrdinalIgnoreCase)
        && (at + 4 == s.Length || s[at + 4] is ' ' or '\t' or '\r' or '\n');

    // XML's NameStartChar, taking every character above U+007F (fail closed; a surrogate pair's high half included).
    private static bool IsNameStart(char ch) => char.IsAsciiLetter(ch) || ch is '_' or ':' || ch > '\u007F';

    private static bool IsYaml(string part) =>
        part.Equals("yaml", StringComparison.OrdinalIgnoreCase) || part.Equals("yml", StringComparison.OrdinalIgnoreCase);

    // The part after the name's last '.'; a name without a '.' after its first character has none.
    private static bool HasYamlLastPart(string path)
    {
        var name = Path.GetFileName(path);
        var dot = name.LastIndexOf('.');
        return dot > 0 && IsYaml(name[(dot + 1)..]);
    }
}
