using System.Buffers;
using System.Text;
using TswapCore.Fingerprints;

namespace TswapCore.Extract;

/// <summary>What one recorded part of a <see cref="RedactedText"/> is.</summary>
public enum RedactedPartKind
{
    /// <summary>Text from a scanned file, a rules file or an attach entry that D7's comparisons left unreplaced.</summary>
    File,

    /// <summary>D7's generated text: a replacement, the empty part's <c>x</c>, a position, a collision suffix or a hash.</summary>
    Generated,

    /// <summary>A path or a name's stem: exempt as a class, never judged.</summary>
    Path,

    /// <summary>tswap's own fixed text inside a component (a key path's separators and escapes).</summary>
    Fixed,
}

/// <summary>One part of a rendered component, as rendered (after <see cref="Validation.TerminalSafeLine"/>).</summary>
public readonly record struct RedactedPart(RedactedPartKind Kind, string Text)
{
    public override string ToString() => $"RedactedPart({Kind}, length {Text.Length})";
}

/// <summary>
/// Brief T72b (#171), D7: a component extract prints that comes from a scanned file, an attach entry or a rules file.
/// Its only constructor is <see cref="OutputRedaction"/>'s, so nothing file-derived reaches output another way.
/// <see cref="ToString"/> prints nothing of the text.
/// </summary>
public sealed class RedactedText
{
    private RedactedText(IReadOnlyList<RedactedPart> parts)
    {
        Parts = parts;
        var plain = string.Concat(parts.Select(p => p.Text));
        Text = OutputRedaction.MarkForTests ? "\u0001" + plain + "\u0002" : plain;
    }

    /// <summary>The parts, rendered: what the output holds (between U+0001 and U+0002 when <see cref="OutputRedaction.MarkForTests"/>).</summary>
    public IReadOnlyList<RedactedPart> Parts { get; }

    /// <summary>The text output carries.</summary>
    public string Text { get; }

    public override string ToString() => $"RedactedText({Parts.Count} parts)";

    /// <summary>This key-path text as a location key: <c>@document</c> and <c>~N</c> (generated) appended.</summary>
    public RedactedText WithLocation(int document, int duplicate) =>
        Factory.Make([.. Parts, new(RedactedPartKind.Generated, "@" + document + (duplicate >= 2 ? "~" + duplicate : ""))]);

    /// <summary>Only <see cref="OutputRedaction"/> makes one (the nested type reaches the private constructor).</summary>
    internal static class Factory
    {
        internal static RedactedText Make(IReadOnlyList<RedactedPart> parts)
        {
            var text = new RedactedText(parts);
            OutputRedaction.RecorderForTests?.Invoke(text);
            return text;
        }
    }
}

/// <summary>
/// Brief T72b (#171), D7: the output rule. Holds one run's members: S (hit values, matched by containment at any length)
/// and N (no-hit values, matched only as a whole token, <see cref="TokenBoundary.IsDelimited"/>, at every length), each
/// with its forms (itself, NFC, NFD and <see cref="SecretVariants.For"/>'s texts, ignoring case) and each form's
/// <see cref="NameForm"/>. A component is compared raw and in <see cref="NameForm"/>, in D4's percent-decoded and
/// format-free copies too ("D7's comparisons"). Each key segment and name part is judged on its own, then the rendered
/// component is re-checked with every replacement, generated text and path read as a break.
/// </summary>
public sealed class OutputRedaction
{
    /// <summary>Test seam: each <see cref="RedactedText"/> renders between U+0001 and U+0002 (set and reset by tests).</summary>
    internal static bool MarkForTests;

    /// <summary>Test seam: handed every <see cref="RedactedText"/> made.</summary>
    internal static Action<RedactedText>? RecorderForTests;

    /// <summary>The break a mask is read as in a raw re-check: <see cref="TokenBoundary.IsDelimited"/> reads it as a non-word neighbour.</summary>
    private const char Break = '￿';

    private readonly Dictionary<string, bool> _raw = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, bool> _named = new(StringComparer.Ordinal);
    private readonly SearchValues<string>? _rawSearch;
    private readonly SearchValues<string>? _namedSearch;
    private readonly Func<string, bool>? _containsStored;

    /// <summary>A run with no members: nothing matches (paths, fixed text).</summary>
    public static OutputRedaction Empty { get; } = new([], []);

    /// <param name="s">S: hit values (and the other S members), matched by containment.</param>
    /// <param name="n">N: no-hit values, matched only as a whole token.</param>
    /// <param name="containsStored">
    /// Brief B3a (#171), D4: whether a text holds a stored value (the vault's <see cref="IExtractVault.ContainsStored"/>),
    /// asked of a component's raw text and of D4's decoded copies; null: none.
    /// </param>
    public OutputRedaction(IEnumerable<string> s, IEnumerable<string> n, Func<string, bool>? containsStored = null)
    {
        _containsStored = containsStored;
        foreach (var member in s.Where(m => m.Length > 0))
            Add(member, contained: true);
        foreach (var member in n.Where(m => m.Length > 0))
            Add(member, contained: false);
        if (_raw.Count > 0)
            _rawSearch = SearchValues.Create(_raw.Keys.ToArray(), StringComparison.OrdinalIgnoreCase);
        if (_named.Count > 0)
            _namedSearch = SearchValues.Create(_named.Keys.ToArray(), StringComparison.OrdinalIgnoreCase);
    }

    private void Add(string member, bool contained)
    {
        foreach (var form in Forms(member))
        {
            _raw[form] = contained || (_raw.TryGetValue(form, out var c) && c);
            var named = NameForm(form);
            if (named.Length > 0)
                _named[named] = contained || (_named.TryGetValue(named, out var d) && d);
        }
    }

    /// <summary>A member's forms: itself, its NFC and NFD forms, and <see cref="SecretVariants.For"/>'s texts.</summary>
    internal static IEnumerable<string> Forms(string member)
    {
        yield return member;
        if (UnicodeText.FindLoneSurrogate(member) is null)
        {
            yield return member.Normalize(NormalizationForm.FormC);
            yield return member.Normalize(NormalizationForm.FormD);
        }
        foreach (var (_, text) in SecretVariants.For(member))
            yield return text;
    }

    /// <summary>D7's name-part transformation: lower-case, every character outside <c>[a-z0-9_-]</c> to <c>-</c>, runs collapsed, ends trimmed.</summary>
    public static string NameForm(string text)
    {
        var builder = new StringBuilder(text.Length);
        foreach (var ch in text.ToLowerInvariant())
        {
            var c = ch is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-' ? ch : '-';
            if (c == '-' && builder.Length > 0 && builder[^1] == '-')
                continue;
            builder.Append(c);
        }
        return builder.ToString().Trim('-');
    }

    /// <summary>
    /// Whether D7's comparisons find a member in <paramref name="component"/> (raw and NameForm, in each of D4's copies),
    /// or, from B3a (D4), the vault finds a stored value in it or in either decoded copy.
    /// </summary>
    public bool Matches(string component)
    {
        if (component.Length == 0 || (_rawSearch is null && _namedSearch is null && _containsStored is null))
            return false;
        foreach (var copy in ValueShapes.Copies(component))
        {
            if (_containsStored is not null && _containsStored(copy.Text))
                return true;
            if (Find(copy.Text, _raw, _rawSearch))
                return true;
            if (Find(NameForm(copy.Text), _named, _namedSearch))
                return true;
        }
        return false;
    }

    /// <summary>The whole re-check: <paramref name="masked"/> holds <see cref="Break"/> where generated text or a path stands.</summary>
    private bool MatchesMasked(string masked)
    {
        if (_rawSearch is null && _namedSearch is null && _containsStored is null)
            return false;
        foreach (var copy in ValueShapes.Copies(masked))
        {
            // B3a (D4, fail-closed): a stored value across two segments of the rendered text, per unmasked run.
            if (_containsStored is not null && copy.Text.Split(Break).Any(run => run.Length > 0 && _containsStored(run)))
                return true;
            if (Find(copy.Text, _raw, _rawSearch))
                return true;
            // NameForm per unmasked run, so a mask can't bridge two runs.
            foreach (var run in copy.Text.Split(Break))
                if (Find(NameForm(run), _named, _namedSearch))
                    return true;
        }
        return false;
    }

    /// <summary>Every occurrence a search finds: S (contained) matches at once, N only where delimited.</summary>
    private static bool Find(string text, Dictionary<string, bool> forms, SearchValues<string>? search)
    {
        if (search is null || text.Length == 0)
            return false;
        var span = text.AsSpan();
        var offset = 0;
        while (offset < span.Length)
        {
            var at = span[offset..].IndexOfAny(search);
            if (at < 0)
                return false;
            var start = offset + at;
            foreach (var (form, contained) in forms)
            {
                if (form.Length > span.Length - start || !span.Slice(start, form.Length).Equals(form, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (contained || TokenBoundary.IsDelimited(span, start, form.Length))
                    return true;
            }
            offset = start + 1;
        }
        return false;
    }

    // ------------------------------------------------------------------ rendering

    private static string Safe(string text) => Validation.TerminalSafeLine(text);

    /// <summary>A path or file name: exempt, never judged, rendered through <see cref="Validation.TerminalSafeLine"/>.</summary>
    public static RedactedText Path(string path) => RedactedText.Factory.Make([new(RedactedPartKind.Path, Safe(path))]);

    /// <summary>
    /// Brief B3a (#171), D11: a secret's name from the vault, given already through the vault matcher's
    /// <see cref="SecretMatcher.RedactName"/>: judged as one component, and <c>[name]</c> when D7's comparisons match it.
    /// </summary>
    public RedactedText VaultName(string redactedName) => Judged(redactedName) ?? Generated("[name]");

    /// <summary>One judged component (a field name, the advice's <c>&lt;k&gt;</c>): itself, or null when it matches.</summary>
    public RedactedText? Judged(string component) =>
        Matches(component) ? null : RedactedText.Factory.Make([new(RedactedPartKind.File, Safe(component))]);

    /// <summary>
    /// An attach entry's location (<c>&lt;file&gt;#&lt;key part&gt;</c>), already judged by its caller: the file a path, the key
    /// part file-derived text (its <c>@document</c> and <c>~N</c> inside it).
    /// </summary>
    public static RedactedText Entry(string location)
    {
        var hash = location.IndexOf('#');
        return hash < 0
            ? RedactedText.Factory.Make([new(RedactedPartKind.File, Safe(location))])
            : RedactedText.Factory.Make([new(RedactedPartKind.Path, Safe(location[..hash])), new(RedactedPartKind.Fixed, "#"),
                new(RedactedPartKind.File, Safe(location[(hash + 1)..]))]);
    }

    /// <summary>A text built only from tswap's generated text (a replacement on its own).</summary>
    public static RedactedText Generated(string text) => RedactedText.Factory.Make([new(RedactedPartKind.Generated, text)]);

    private const string KeyEscapes = "\\.#[]~@";

    /// <summary>
    /// D7's key-path text: text segments joined by <c>.</c>, indices <c>[n]</c>, escapes in a key's text; a matching or
    /// undecodable segment <c>[key]</c>, a complex one <c>[complex]</c>, an alias <c>[alias]</c>; the empty path
    /// <c>(root)</c>. <paramref name="keyItem"/> appends a key item's <c>[key]</c>. <paramref name="suffix"/> adds a
    /// location key's <c>@document</c> and <c>~N</c> (generated).
    /// </summary>
    public RedactedText KeyPath(KeyPath path, bool keyItem = false, string? suffix = null)
    {
        var parts = new List<RedactedPart>();
        var masked = new StringBuilder();
        var segments = path.Segments();
        if (segments.Count == 0 && !keyItem)
        {
            parts.Add(new(RedactedPartKind.Generated, "(root)"));
            return Finish(parts, masked, suffix, "[key]");
        }
        var first = true;
        foreach (var segment in segments)
        {
            if (segment.Index is { } index)
            {
                Add(parts, masked, RedactedPartKind.Generated, $"[{index}]");
                first = false;
                continue;
            }
            if (!first)
                Add(parts, masked, RedactedPartKind.Fixed, ".");
            first = false;
            if (segment.Text is { } text && !Matches(text))
            {
                foreach (var ch in text)
                {
                    if (KeyEscapes.Contains(ch))
                        Add(parts, masked, RedactedPartKind.Fixed, "\\");
                    Add(parts, masked, RedactedPartKind.File, ch.ToString());
                }
            }
            else
            {
                var replacement = segment.Complex ? "[complex]" : segment.Alias ? "[alias]" : "[key]";
                Add(parts, masked, RedactedPartKind.Generated, replacement);
            }
        }
        if (keyItem)
        {
            if (!first)
                Add(parts, masked, RedactedPartKind.Fixed, ".");
            Add(parts, masked, RedactedPartKind.Generated, "[key]");
        }
        return Finish(parts, masked, suffix, "[key]");
    }

    private static void Add(List<RedactedPart> parts, StringBuilder masked, RedactedPartKind kind, string text)
    {
        if (kind is RedactedPartKind.File && parts.Count > 0 && parts[^1].Kind is RedactedPartKind.File)
            parts[^1] = parts[^1] with { Text = parts[^1].Text + text };
        else
            parts.Add(new(kind, text));
        masked.Append(kind is RedactedPartKind.File or RedactedPartKind.Fixed ? text : Break.ToString());
    }

    /// <summary>The whole re-check, then <see cref="Validation.TerminalSafeLine"/> per part.</summary>
    private RedactedText Finish(List<RedactedPart> parts, StringBuilder masked, string? suffix, string whole)
    {
        if (parts.Any(p => p.Kind is RedactedPartKind.File) && MatchesMasked(masked.ToString()))
            parts = [new(RedactedPartKind.Generated, whole)];
        var safe = parts.Select(p => p.Kind is RedactedPartKind.File ? p with { Text = Safe(p.Text) } : p).ToList();
        if (suffix is not null)
            safe.Add(new(RedactedPartKind.Generated, suffix));
        return RedactedText.Factory.Make(safe);
    }

    /// <summary>
    /// D7's name parts (a key path's segments as name parts, <c>key</c> for a redacted or unprintable segment, an index's
    /// number), each judged, then the whole key-derived part re-checked; a surviving form makes it one <c>key</c>.
    /// Returns the rendered parts (not yet joined to the stem).
    /// </summary>
    public IReadOnlyList<RedactedPart> NameParts(KeyPath path)
    {
        var parts = new List<RedactedPart>();
        var masked = new StringBuilder();
        foreach (var segment in path.Segments())
        {
            if (parts.Count > 0)
            {
                parts.Add(new(RedactedPartKind.Fixed, "-"));
                masked.Append('-');
            }
            if (segment.Index is { } index)
            {
                parts.Add(new(RedactedPartKind.Generated, index.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                masked.Append(Break);
                continue;
            }
            if (segment.Text is { } text && !Matches(text))
            {
                var part = NamePart(text);
                if (part.Length == 0)
                {
                    parts.Add(new(RedactedPartKind.Generated, "x"));
                    masked.Append(Break);
                }
                else if (Matches(part))
                {
                    parts.Add(new(RedactedPartKind.Generated, "key"));
                    masked.Append(Break);
                }
                else
                {
                    parts.Add(new(RedactedPartKind.File, part));
                    masked.Append(part);
                }
                continue;
            }
            parts.Add(new(RedactedPartKind.Generated, "key"));
            masked.Append(Break);
        }
        if (parts.Any(p => p.Kind is RedactedPartKind.File) && MatchesMasked(masked.ToString()))
            return [new(RedactedPartKind.Generated, "key")];
        return parts;
    }

    /// <summary>D7's part transformation (the empty result is the caller's <c>x</c>).</summary>
    public static string NamePart(string text) => NameForm(text);

    /// <summary>A name assembled by <see cref="ExtractNaming"/>: its parts, made into one text.</summary>
    internal static RedactedText FromParts(IReadOnlyList<RedactedPart> parts) => RedactedText.Factory.Make(parts);
}
