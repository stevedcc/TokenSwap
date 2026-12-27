using System.Text.RegularExpressions;

namespace TswapCore.Markers;

/// <summary>
/// Brief T73 (#171), D1 and D2: the marker grammar. A marker's tail is <c>NAME[:suffix][:word]…</c>: one suffix at most,
/// right after the name, then marker words from the closed list <see cref="Words"/>, all joined with ':'. This is the
/// only place that names a word; later briefs add theirs to <see cref="Words"/> and <see cref="Conflicts"/>.
/// </summary>
public static class MarkerSyntax
{
    /// <summary>The marker words, in the design table's order (<see cref="Format"/> writes them in this order).</summary>
    public static readonly IReadOnlyList<string> Words = ["json", "plain", "single", "env"];

    /// <summary>The suffixes, each naming another value of the secret.</summary>
    public static readonly IReadOnlyList<string> Suffixes = ["previous", "totp", "discarded"];

    /// <summary>The pairs that can't be combined, in table order; the first that a tail holds is named.</summary>
    private static readonly (string A, string B)[] Conflicts = [("plain", "single"), ("json", "single"), ("totp", "plain"), ("env", "plain"), ("env", "single"), ("env", "json")];

    /// <summary>A tail <see cref="Parse"/> accepted. <see cref="Token"/> is the name plus its suffix (what is resolved).</summary>
    public sealed record ParsedMarker(string Name, string? Suffix, IReadOnlyList<string> Words)
    {
        public string Token => Suffix is null ? Name : $"{Name}:{Suffix}";
    }

    // Moved from Apply.cs with their patterns unchanged (brief T73 D1). Fix round 3/4: every marker on a line is matched,
    // its tail (group 1) ending at white space or '#'.
    internal static readonly Regex AnyMarker = new(@"#\s*tswap\s*:\s*([a-zA-Z0-9_-]+(?::[^\s#]*)*)");
    // #311: a secret name followed by '.' in a marker is a field (or a typo), never a request for the secret.
    internal static readonly Regex DottedMarker = new(@"#\s*tswap\s*:\s*([a-zA-Z0-9_-]+)\.([^\s#]*)");
    /// <summary>The design's marker-shaped text: the prefix alone.</summary>
    internal static readonly Regex MarkerShaped = new(@"#\s*tswap\s*:");

    // #536: the name after a marker's prefix, whatever follows it (a bad marker's too), over a whole text. The
    // same white space as AnyMarker, line breaks included: a decoded JSON string or a stray CR can put one inside a marker.
    // Over raw text this can also take a name from the next line, which only costs a new secret that name.
    private static readonly Regex MarkerName = new(@"#\s*tswap\s*:\s*(?<name>[a-zA-Z0-9_-]+)",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    /// <summary>#536: adds the name of every marker in <paramref name="text"/> to <paramref name="names"/>, well-formed or not.</summary>
    internal static void AddNames(string text, ISet<string> names)
    {
        for (var m = MarkerName.Match(text); m.Success; m = m.NextMatch())
            names.Add(m.Groups["name"].Value);
    }

    internal const string EmptyPartReason = "Every ':' must be followed by a suffix or a word.";
    internal const string SuffixOutOfPlaceReason = "One suffix at most, right after the name.";
    internal const string RepeatedWordReason = "Each word may appear once.";

    /// <summary>D2's reason for a part that is neither a suffix nor a word (also the JSON path's for a tail without a name).</summary>
    public static string UnknownPartReason =>
        "After the name and suffix come marker words, lower case and joined with ':': " + Listed(Words) +
        " (# tswap: NAME:plain, # tswap: NAME:previous:single).";

    private static string Listed(IReadOnlyList<string> words) =>
        words.Count == 1 ? $"'{words[0]}'"
            : string.Join(", ", words.Take(words.Count - 1).Select(w => $"'{w}'")) + $" and '{words[^1]}'";

    /// <summary>
    /// D1: reads a tail (an <see cref="AnyMarker"/> match's group 1, or one built from it, so part 0 is a name). Parts
    /// are judged left to right and the first failing part gives the reason; then the conflicts, over the whole tail.
    /// Null with <paramref name="problem"/> set (D2's reason sentence) when refused.
    /// </summary>
    public static ParsedMarker? Parse(string tail, out string? problem)
    {
        var parts = tail.Split(':');
        string? suffix = null;
        List<string> words = [];
        for (var i = 1; i < parts.Length; i++)
        {
            var part = parts[i];
            if (part.Length == 0)
                return Refuse(EmptyPartReason, out problem);
            if (Suffixes.Contains(part, StringComparer.Ordinal))
            {
                if (i != 1)
                    return Refuse(SuffixOutOfPlaceReason, out problem);
                suffix = part;
            }
            else if (Words.Contains(part, StringComparer.Ordinal))
            {
                if (words.Contains(part, StringComparer.Ordinal))
                    return Refuse(RepeatedWordReason, out problem);
                words.Add(part);
            }
            else
            {
                return Refuse(UnknownPartReason, out problem);
            }
        }
        foreach (var (a, b) in Conflicts)
            if (Holds(a) && Holds(b))
                return Refuse($"'{a}' and '{b}' can't be combined.", out problem);

        problem = null;
        return new ParsedMarker(parts[0], suffix, words);

        bool Holds(string part) => part == suffix || words.Contains(part, StringComparer.Ordinal);
    }

    private static ParsedMarker? Refuse(string reason, out string? problem)
    {
        problem = reason;
        return null;
    }

    /// <summary>D2's refusal for a malformed tail: today's text, then the reason sentence.</summary>
    public static string Refusal(string tail, int line, string problem) =>
        $"Unknown marker '# tswap: {Validation.Printable(tail)}' (line {line}): the suffixes are ':previous', ':totp' and ':discarded'. {problem}";

    /// <summary>The tail for a name, a suffix and words, the words in <see cref="Words"/>' order.</summary>
    public static string Format(string name, string? suffix, IEnumerable<string> words)
    {
        var set = words.ToHashSet(StringComparer.Ordinal);
        var parts = new List<string> { name };
        if (suffix is not null) parts.Add(suffix);
        parts.AddRange(Words.Where(set.Contains));
        return string.Join(':', parts);
    }

    /// <summary>
    /// D3: true when any line (the content split on '\n', so no match spans a line break) has an <see cref="AnyMarker"/>
    /// match whose tail <see cref="Parse"/> accepts with at least one word.
    /// </summary>
    public static bool UsesWords(string content)
    {
        foreach (var line in content.Split('\n'))
            foreach (Match m in AnyMarker.Matches(line))
                if (Parse(m.Groups[1].Value, out _) is { Words.Count: > 0 })
                    return true;
        return false;
    }

    // D2: a separator (white space then an optional ':' or U+FF1A, or U+FF1A directly), optional white space, and a word
    // ending at white space, '#', ':' or the end of the line.
    private static readonly Regex SpaceForm = new(@"\A(?:\s+[:\uFF1A]?|\uFF1A)\s*([^\s#:]+)(?=[\s#:]|\z)");

    /// <summary>
    /// D2: the word as written when the text right after a tail is the space form of a marker word (equal, ignoring
    /// case, to one of <see cref="Words"/>); otherwise null.
    /// </summary>
    public static string? SpaceFormWord(string restOfLine)
    {
        var m = SpaceForm.Match(restOfLine);
        if (!m.Success) return null;
        var word = m.Groups[1].Value;
        return Words.Any(w => w.Equals(word, StringComparison.OrdinalIgnoreCase)) ? word : null;
    }

    /// <summary>D2's warning for a space-form word after <paramref name="tail"/>, or null when there is none.</summary>
    internal static string? SpaceFormWarning(string tail, string restOfLine, int line)
    {
        if (SpaceFormWord(restOfLine) is not { } word) return null;
        var suggested = $"{tail}:{word.ToLowerInvariant()}";
        var suggestion = Parse(suggested, out _) is null ? "" : $" (# tswap: {Validation.Printable(suggested)})";
        return $"Warning: line {line}: '# tswap: {Validation.Printable(tail)}' is followed by '{Validation.Printable(word)}', " +
               $"which isn't read: marker words are joined to the marker with ':'{suggestion}.";
    }
}
