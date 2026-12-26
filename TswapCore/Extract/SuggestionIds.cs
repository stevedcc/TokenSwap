using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using SecretLocator;

namespace TswapCore.Extract;

/// <summary>
/// Brief B5d (#557, #171), decision 1: every suggestion's ID, <c>s-</c> and lower-case hex, a SHA-256 of its location (the
/// file's real path, the canonical key path, the document and the duplicate ordinal), never of its value, line, column or
/// length. 4 hex characters; every member of a group that collides on 4 widens to 8, then 16 (then, never seen outside a
/// test seam, the whole hash). The map is made once per scan, after the demotion and before any conversion or attach.
/// Nothing here prints.
/// </summary>
public static class SuggestionIds
{
    /// <summary>The IDs <c>--convert</c> takes: <c>s-</c> and 4, 8, 16 or 64 lower-case hex characters.</summary>
    public static readonly Regex Shape = new(@"\As-(?:[0-9a-f]{4}|[0-9a-f]{8}|[0-9a-f]{16}|[0-9a-f]{64})\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    /// <summary>The widths an ID widens through.</summary>
    private static readonly int[] Widths = [4, 8, 16, 64];

    /// <summary>
    /// Test seam: handed each location's canonical key path and its hash; returns the hash used (to force collisions).
    /// </summary>
    internal static Func<string, byte[], byte[]>? HashForTests;

    /// <summary>One suggestion's location: what its ID hashes.</summary>
    internal readonly record struct Location(string RealPath, KeyPath Path, int Document, int Duplicate)
    {
        public override string ToString() => $"Location(@{Document}, ~{Duplicate})";
    }

    /// <summary>
    /// The IDs of <paramref name="locations"/>, by key (reference identity); two equal IDs are an internal error.
    /// </summary>
    internal static Dictionary<object, string> Build(IReadOnlyList<(object Key, Location Location)> locations)
    {
        var hashes = locations.Select(l => Hash(l.Location)).ToList();
        var width = locations.Select(_ => 0).ToArray();
        // Widen every member of a colliding group, then look again at the wider IDs (a widened pair stays widened).
        for (var level = 0; level < Widths.Length - 1; level++)
        {
            var groups = Enumerable.Range(0, locations.Count).Where(i => width[i] == level)
                .GroupBy(i => Hex(hashes[i], Widths[level]), StringComparer.Ordinal);
            foreach (var group in groups.Where(g => g.Count() > 1))
                foreach (var i in group)
                    width[i] = level + 1;
        }
        var ids = new Dictionary<object, string>(ReferenceEqualityComparer.Instance);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < locations.Count; i++)
        {
            var id = "s-" + Hex(hashes[i], Widths[width[i]]);
            if (!seen.Add(id))
                throw new InvalidOperationException("Two suggestions share an ID.");
            ids.Add(locations[i].Key, id);
        }
        return ids;
    }

    private static byte[] Hash(Location location)
    {
        var canonical = KeyPathText.Canonical(location.Path);
        var text = string.Join('\0', location.RealPath, canonical, location.Document.ToString(CultureInfo.InvariantCulture),
            location.Duplicate.ToString(CultureInfo.InvariantCulture));
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        return HashForTests?.Invoke(canonical, hash) ?? hash;
    }

    private static string Hex(byte[] hash, int characters) => Convert.ToHexStringLower(hash)[..characters];
}
