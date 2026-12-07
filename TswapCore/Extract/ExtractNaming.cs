using System.Security.Cryptography;
using System.Text;

namespace TswapCore.Extract;

/// <summary>
/// Brief T72b (#171), D7: names for stored items, <c>&lt;prefix&gt;-[docN-]&lt;path parts&gt;</c>. The prefix is the
/// sanitised <c>--prefix</c> or the file's stem (with the real parent folder's name for a generic stem): a path, exempt.
/// The key-derived parts go through <see cref="OutputRedaction.NameParts"/>. Over 64 characters a name is the first 55,
/// <c>-</c> and 8 hex digits of SHA-256 over the whole name; collisions take <c>-2</c>, <c>-3</c>, … (shortened again),
/// assigned after the re-check, so both are generated text.
/// </summary>
public static class ExtractNaming
{
    public const int MaxLength = 64;

    /// <summary>Test seam: the 8 hex digits of the shortening hash for a whole name (null: SHA-256).</summary>
    internal static Func<string, string>? HashForTests;

    private static readonly string[] GenericStems = ["values", "config", "settings", "secrets", "appsettings", "application"];

    /// <summary>
    /// The prefix's text before the part transformation: <paramref name="prefixOption"/>, or the file's stem (the name
    /// without its last extension), or for a generic stem the real parent folder's name, <c>-</c> and the stem.
    /// </summary>
    public static string PrefixSource(string? prefixOption, string realPath)
    {
        if (prefixOption is not null)
            return prefixOption;
        var stem = Path.GetFileNameWithoutExtension(realPath);
        if (IsGeneric(stem))
            return Path.GetFileName(Path.GetDirectoryName(realPath) ?? "") + "-" + stem;
        return stem;
    }

    private static bool IsGeneric(string stem) =>
        GenericStems.Any(g => stem.Equals(g, StringComparison.OrdinalIgnoreCase)
            || (stem.Length > g.Length + 1 && stem.StartsWith(g, StringComparison.OrdinalIgnoreCase) && stem[g.Length] is '-' or '_' or '.'));

    /// <summary>A part: <see cref="OutputRedaction.NameForm"/>, or <c>x</c> when that is empty.</summary>
    public static string Part(string text) => OutputRedaction.NameForm(text) is { Length: > 0 } part ? part : "x";

    /// <summary>
    /// The name of an item: the prefix part (a path), <c>docN</c> for documents 2 and later, the key-derived parts, and a
    /// collision suffix when <paramref name="collision"/> is 2 or more; shortened when over 64 characters.
    /// </summary>
    public static RedactedText Name(string prefixPart, int document, IReadOnlyList<RedactedPart> keyParts, int collision = 1)
    {
        var parts = new List<RedactedPart> { new(RedactedPartKind.Path, prefixPart) };
        if (document >= 2)
        {
            parts.Add(new(RedactedPartKind.Fixed, "-"));
            parts.Add(new(RedactedPartKind.Generated, $"doc{document}"));
        }
        if (keyParts.Count > 0)
        {
            parts.Add(new(RedactedPartKind.Fixed, "-"));
            parts.AddRange(keyParts);
        }
        if (collision >= 2)
        {
            parts.Add(new(RedactedPartKind.Fixed, "-"));
            parts.Add(new(RedactedPartKind.Generated, collision.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        }
        var whole = string.Concat(parts.Select(p => p.Text));
        if (whole.Length > MaxLength)
            parts = Shorten(parts, whole);
        return OutputRedaction.FromParts(parts);
    }

    /// <summary>The first 55 characters (parts cut where they fall), <c>-</c>, and the hash of the whole name.</summary>
    private static List<RedactedPart> Shorten(List<RedactedPart> parts, string whole)
    {
        var kept = new List<RedactedPart>();
        var left = MaxLength - 9;
        foreach (var part in parts)
        {
            if (left == 0)
                break;
            var text = part.Text.Length <= left ? part.Text : part.Text[..left];
            kept.Add(part with { Text = text });
            left -= text.Length;
        }
        kept.Add(new(RedactedPartKind.Fixed, "-"));
        kept.Add(new(RedactedPartKind.Generated, Hash(whole)));
        return kept;
    }

    /// <summary>The first 8 lower-case hex digits of SHA-256 over the UTF-8 of <paramref name="name"/>.</summary>
    public static string Hash(string name) =>
        HashForTests?.Invoke(name) ?? Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name)))[..8].ToLowerInvariant();
}
