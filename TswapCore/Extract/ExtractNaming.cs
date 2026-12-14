using System.Security.Cryptography;
using System.Text;

namespace TswapCore.Extract;

/// <summary>
/// Brief T72b (#171), D7: names for stored items, <c>&lt;prefix&gt;-[docN-]&lt;path parts&gt;</c>. The prefix is the
/// sanitised <c>--prefix</c> or the file's stem (with the real parent folder's name for a generic stem): a path, exempt.
/// The key-derived parts go through <see cref="OutputRedaction.NameParts"/>. Over 64 characters a name keeps the prefix,
/// 8 hex digits of SHA-256 over the whole name and the last keys (brief B5a, D4); collisions take <c>-2</c>, <c>-3</c>, ...
/// (shortened again), assigned after the re-check, so both are generated text.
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
    /// collision suffix when <paramref name="collision"/> is 2 or more; shortened when over 64 characters (brief B5a, D4:
    /// the prefix, the hash and the last keys). <paramref name="redaction"/> judges a last key cut by the shortening (null:
    /// <see cref="OutputRedaction.Empty"/>).
    /// </summary>
    public static RedactedText Name(string prefixPart, int document, IReadOnlyList<RedactedPart> keyParts, int collision = 1,
        OutputRedaction? redaction = null)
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
        {
            var prefix = prefixPart + (document >= 2 ? $"-doc{document}" : "");
            parts = Shorten(prefix, keyParts, collision, Hash(whole), redaction ?? OutputRedaction.Empty);
        }
        return OutputRedaction.FromParts(parts);
    }

    /// <summary>D4: the length of <c>-</c> and the 8 hex digits, and of the <c>-</c> after them.</summary>
    private const int HashAndDashes = 10;

    /// <summary>
    /// Brief B5a (#557), D4: <c>P' - H - T C</c>, where <c>T</c> is the longest run of whole key parts from the right that
    /// fits (leading index parts dropped); when none fits, the index parts after the last key are dropped and the prefix
    /// cut (to at least 12 characters); when the last key alone still doesn't fit, its last characters, re-checked with
    /// <see cref="OutputRedaction.Matches"/> (<c>key</c> when they match, <c>x</c> when empty). With no key part but
    /// indices, the prefix, the hash and <c>C</c>.
    /// </summary>
    private static List<RedactedPart> Shorten(string prefix, IReadOnlyList<RedactedPart> keyParts, int collision, string hash, OutputRedaction redaction)
    {
        var suffix = collision >= 2 ? "-" + collision.ToString(System.Globalization.CultureInfo.InvariantCulture) : "";
        var keys = keyParts.Where(p => !(p.Kind is RedactedPartKind.Fixed && p.Text == "-")).ToList();
        var last = keys.FindLastIndex(p => !IsIndex(p));
        List<RedactedPart> kept;
        if (last < 0)
        {
            var cut = prefix[..Math.Min(prefix.Length, MaxLength - 9 - suffix.Length)].TrimEnd('-');
            kept = [new(RedactedPartKind.Path, cut), new(RedactedPartKind.Fixed, "-"), new(RedactedPartKind.Generated, hash)];
        }
        else
        {
            var tail = Tail(keys, MaxLength - prefix.Length - HashAndDashes - suffix.Length);
            if (tail.Count == 0)
            {
                var lastKey = keys[last];
                keys = keys.Take(last + 1).ToList();
                prefix = prefix[..Math.Min(prefix.Length, Math.Max(12, MaxLength - HashAndDashes - suffix.Length - lastKey.Text.Length))].TrimEnd('-');
                var budget = MaxLength - prefix.Length - HashAndDashes - suffix.Length;
                tail = Tail(keys, budget);
                if (tail.Count == 0)
                {
                    // Here |P'| <= 12 and C (an int's "-N") is at most 11 characters, so budget >= 31; the clamp only keeps the
                    // index valid should that ever change (review MiMo M1: no input reaches it, so it has no test row).
                    var cut = lastKey.Text[^Math.Max(budget, 1)..].TrimStart('-', '_');
                    tail = [cut.Length == 0 ? new(RedactedPartKind.Generated, "x")
                        : redaction.Matches(cut) ? new(RedactedPartKind.Generated, "key")
                        : lastKey with { Text = cut }];
                }
            }
            kept = [new(RedactedPartKind.Path, prefix), new(RedactedPartKind.Fixed, "-"), new(RedactedPartKind.Generated, hash), new(RedactedPartKind.Fixed, "-")];
            for (var i = 0; i < tail.Count; i++)
            {
                if (i > 0)
                    kept.Add(new(RedactedPartKind.Fixed, "-"));
                kept.Add(tail[i]);
            }
        }
        if (suffix.Length > 0)
        {
            kept.Add(new(RedactedPartKind.Fixed, "-"));
            kept.Add(new(RedactedPartKind.Generated, suffix[1..]));
        }
        return kept;
    }

    /// <summary>D4: an index part, the number <see cref="OutputRedaction.NameParts"/> writes for an index segment.</summary>
    private static bool IsIndex(RedactedPart part) =>
        part.Kind is RedactedPartKind.Generated && part.Text.Length > 0 && part.Text.All(char.IsAsciiDigit);

    /// <summary>D4 rule 1: the longest run of whole parts from the right within <paramref name="budget"/> (joined by <c>-</c>), leading index parts dropped.</summary>
    private static List<RedactedPart> Tail(List<RedactedPart> keys, int budget)
    {
        var start = keys.Count;
        var length = 0;
        while (start > 0)
        {
            var next = length + keys[start - 1].Text.Length + (length > 0 ? 1 : 0);
            if (next > budget)
                break;
            length = next;
            start--;
        }
        while (start < keys.Count && IsIndex(keys[start]))
            start++;
        return keys.Skip(start).ToList();
    }

    /// <summary>The first 8 lower-case hex digits of SHA-256 over the UTF-8 of <paramref name="name"/>.</summary>
    public static string Hash(string name) =>
        HashForTests?.Invoke(name) ?? Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name)))[..8].ToLowerInvariant();
}
