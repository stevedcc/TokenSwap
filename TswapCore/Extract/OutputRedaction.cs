using System.Buffers;
using System.Text;
using System.Text.RegularExpressions;
using SecretLocator;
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
/// Brief B5a (#557), D1 and D2: the members are secret (S: what this run stores, leaves in place or flags, plus stored
/// values) or plain (N, and the quiet list: hit values that are no item). <see cref="Matches(string)"/> counts both; in
/// <see cref="KeyPath"/> and <see cref="NameParts"/> an ordinary key segment (<see cref="IsOrdinaryKey"/>) is judged
/// against secret members only, and the whole re-check runs secret members over every segment and plain members over
/// the non-ordinary segments.
/// Brief B6d (#580), the owner's decision of 2026-12-23: an embedded block's short inner value (fewer than 8 characters,
/// or all digits, once unwrapped) and its copies are plain members (the short-inner list): still redacted in any other
/// key, but they don't hide an ordinary key name, and a pair name holding one is refused only when it is not an
/// ordinary key. A long inner value's copies stay secret, whatever their own length.
/// </summary>
public sealed class OutputRedaction
{
    /// <summary>Test seam: each <see cref="RedactedText"/> renders between U+0001 and U+0002 (set and reset by tests).</summary>
    internal static bool MarkForTests;

    /// <summary>Test seam: handed every <see cref="RedactedText"/> made.</summary>
    internal static Action<RedactedText>? RecorderForTests;

    /// <summary>The break a mask is read as in a raw re-check: <see cref="TokenBoundary.IsDelimited"/> reads it as a non-word neighbour.</summary>
    private const char Break = '￿';

    private readonly MemberSet _all = new();
    private readonly MemberSet _secret = new();
    private readonly MemberSet _plain = new();

    /// <summary>Brief B6d (#580): the short-inner members alone (also in <see cref="_plain"/>), for <see cref="UsablePairName"/>.</summary>
    private readonly MemberSet _shortInner = new();
    private readonly Func<string, bool>? _containsStored;

    /// <summary>A run with no members: nothing matches (paths, fixed text).</summary>
    public static OutputRedaction Empty { get; } = new([], []);

    /// <summary>
    /// Brief B5a (#557), D1: an ordinary key, at most 40 ASCII letters with single <c>.</c>, <c>_</c> or <c>-</c> between runs
    /// (checked on the segment's raw text).
    /// </summary>
    private static readonly Regex OrdinaryKeyPattern = new(@"\A[A-Za-z]+(?:[._-][A-Za-z]+)*\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    /// <summary>D1's cap: a longer letters-only key is judged as today.</summary>
    public const int OrdinaryKeyMaxLength = 40;

    /// <param name="s">S: secret members (hit values that are items, keys with a hit, comment matches), matched by containment.</param>
    /// <param name="n">N: no-hit values, plain members matched only as a whole token.</param>
    /// <param name="containsStored">
    /// Brief B3a (#171), D4: whether a text holds a stored value (the vault's <see cref="IExtractVault.ContainsStored"/>),
    /// asked of a component's raw text and of D4's decoded copies; null: none.
    /// </param>
    /// <param name="quiet">
    /// Brief B5a (#557), D2: hit values whose judgement is no item (a Silent cell), plain members matched by containment.
    /// </param>
    /// <param name="shortS">
    /// Brief B5e (#557) item 1: secret members matched by containment as S is, but only as themselves and their NFC and NFD
    /// spellings: their whitespace-stripped, base64 and base64url forms (<c>Ig</c> of <c>"</c>) are left out. The caller
    /// decides which members these are (ExtractScan.Collect, since brief B6d (#580), the owner's decision of 2026-12-23:
    /// the copies of an embedded block's long inner values shorter than <see cref="ShortMemberLength"/> characters).
    /// </param>
    /// <param name="shortInner">
    /// Brief B6d (#580), the owner's decision of 2026-12-23: plain members matched by containment, with their encoded forms
    /// only when they have <see cref="ShortMemberLength"/> characters or more (a shorter one as <paramref name="shortS"/>'s
    /// are). So an ordinary key segment doesn't hide one; a pair name that is not an ordinary key and holds one is refused
    /// (<see cref="UsablePairName"/>). A form that is also a secret member stays secret. The caller decides which members
    /// these are (ExtractScan.Collect: an embedded block's short inner values, as unwrapped, and their copies).
    /// </param>
    public OutputRedaction(IEnumerable<string> s, IEnumerable<string> n, Func<string, bool>? containsStored = null, IEnumerable<string>? quiet = null,
        IEnumerable<string>? shortS = null, IEnumerable<string>? shortInner = null)
    {
        _containsStored = containsStored;
        foreach (var member in s.Where(m => m.Length > 0))
        {
            Add(_all, member, contained: true);
            Add(_secret, member, contained: true);
        }
        foreach (var member in (shortS ?? []).Where(m => m.Length > 0))
        {
            Add(_all, member, contained: true, encoded: false);
            Add(_secret, member, contained: true, encoded: false);
        }
        foreach (var member in (shortInner ?? []).Where(m => m.Length > 0))
        {
            var encoded = member.Length >= ShortMemberLength;
            Add(_all, member, contained: true, encoded: encoded);
            Add(_plain, member, contained: true, encoded: encoded);
            Add(_shortInner, member, contained: true, encoded: encoded);
        }
        foreach (var member in (quiet ?? []).Where(m => m.Length > 0))
        {
            Add(_all, member, contained: true);
            Add(_plain, member, contained: true);
        }
        foreach (var member in n.Where(m => m.Length > 0))
        {
            Add(_all, member, contained: false);
            Add(_plain, member, contained: false);
        }
        // D2: a form in both classes counts as secret (the secret pass sees more of the text than the plain pass).
        _plain.RemoveAll(_secret);
        _shortInner.RemoveAll(_secret);
        _all.Seal();
        _secret.Seal();
        _plain.Seal();
        _shortInner.Seal();
    }

    /// <summary>
    /// Brief B5e (#557) item 1: an embedded inner member shorter than this is matched without its encoded forms (brief B6d
    /// (#580), the owner's decision of 2026-12-23: a short-inner member as a long inner value's copy).
    /// </summary>
    public const int ShortMemberLength = 4;

    private static void Add(MemberSet set, string member, bool contained, bool encoded = true)
    {
        foreach (var form in encoded ? Forms(member) : UnicodeForms(member))
        {
            set.Raw[form] = contained || (set.Raw.TryGetValue(form, out var c) && c);
            var named = NameForm(form);
            if (named.Length > 0)
                set.Named[named] = contained || (set.Named.TryGetValue(named, out var d) && d);
        }
    }

    /// <summary>One class of members: each form raw (ignoring case) and in <see cref="NameForm"/>, with whether it is matched by containment.</summary>
    private sealed class MemberSet
    {
        public readonly Dictionary<string, bool> Raw = new(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string, bool> Named = new(StringComparer.Ordinal);
        public SearchValues<string>? RawSearch { get; private set; }
        public SearchValues<string>? NamedSearch { get; private set; }
        public bool IsEmpty => RawSearch is null && NamedSearch is null;

        public void RemoveAll(MemberSet other)
        {
            foreach (var form in other.Raw.Keys)
                Raw.Remove(form);
            foreach (var form in other.Named.Keys)
                Named.Remove(form);
        }

        public void Seal()
        {
            if (Raw.Count > 0)
                RawSearch = SearchValues.Create(Raw.Keys.ToArray(), StringComparison.OrdinalIgnoreCase);
            if (Named.Count > 0)
                NamedSearch = SearchValues.Create(Named.Keys.ToArray(), StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>
    /// Brief B5a (#557), D1: whether <paramref name="segmentText"/> is an ordinary key: ASCII letters with single <c>.</c>,
    /// <c>_</c> or <c>-</c> between runs, at most <see cref="OrdinaryKeyMaxLength"/> characters. Such a key segment is
    /// judged in <see cref="KeyPath"/> and <see cref="NameParts"/> against secret members and stored values only.
    /// </summary>
    public static bool IsOrdinaryKey(string segmentText) =>
        segmentText.Length <= OrdinaryKeyMaxLength && OrdinaryKeyPattern.IsMatch(segmentText);

    /// <summary>A member's forms: itself, its NFC and NFD forms, and <see cref="SecretVariants.For"/>'s texts.</summary>
    internal static IEnumerable<string> Forms(string member)
    {
        foreach (var form in UnicodeForms(member))
            yield return form;
        foreach (var (_, text) in SecretVariants.For(member))
            yield return text;
    }

    /// <summary>A member itself and, unless it holds a lone surrogate, its NFC and NFD forms.</summary>
    private static IEnumerable<string> UnicodeForms(string member)
    {
        yield return member;
        if (UnicodeText.FindLoneSurrogate(member) is null)
        {
            yield return member.Normalize(NormalizationForm.FormC);
            yield return member.Normalize(NormalizationForm.FormD);
        }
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
    /// or, from B3a (D4), the vault finds a stored value in it or in either decoded copy. Every member class counts.
    /// </summary>
    public bool Matches(string component) => Matches(component, _all);

    /// <summary>Brief B5a (#557), D2: <see cref="Matches(string)"/> over secret members and stored values only.</summary>
    private bool MatchesSecret(string component) => Matches(component, _secret);

    /// <summary>D2: an ordinary key segment is judged against secret members only, any other with <see cref="Matches(string)"/>.</summary>
    private bool MatchesSegment(string text, bool ordinary) => ordinary ? MatchesSecret(text) : Matches(text);

    private bool Matches(string component, MemberSet set)
    {
        if (component.Length == 0 || (set.IsEmpty && _containsStored is null))
            return false;
        foreach (var copy in ValueShapes.Copies(component))
        {
            if (_containsStored is not null && _containsStored(copy.Text))
                return true;
            if (Find(copy.Text, set.Raw, set.RawSearch))
                return true;
            if (Find(NameForm(copy.Text), set.Named, set.NamedSearch))
                return true;
        }
        return false;
    }

    /// <summary>
    /// The whole re-check, D2's two passes: secret members and stored values over <paramref name="masked"/> (every segment
    /// visible), then, when <paramref name="runPlain"/>, plain members over <paramref name="plainMasked"/> (ordinary
    /// segments and the separators beside them masked). Each holds <see cref="Break"/> where generated text or a path stands.
    /// </summary>
    private bool MatchesWhole(string masked, string plainMasked, bool runPlain) =>
        MatchesMasked(masked, _secret, _containsStored) || (runPlain && MatchesMasked(plainMasked, _plain, null));

    private static bool MatchesMasked(string masked, MemberSet set, Func<string, bool>? containsStored)
    {
        if (set.IsEmpty && containsStored is null)
            return false;
        foreach (var copy in ValueShapes.Copies(masked))
        {
            // B3a (D4, fail-closed): a stored value across two segments of the rendered text, per unmasked run.
            if (containsStored is not null && copy.Text.Split(Break).Any(run => run.Length > 0 && containsStored(run)))
                return true;
            if (Find(copy.Text, set.Raw, set.RawSearch))
                return true;
            // NameForm per unmasked run, so a mask can't bridge two runs.
            foreach (var run in copy.Text.Split(Break))
                if (Find(NameForm(run), set.Named, set.NamedSearch))
                    return true;
        }
        return false;
    }

    /// <summary>Every occurrence a search finds: contained forms match at once, the others only where delimited.</summary>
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
    /// Brief B5a (#557), D2: how a key segment or name part was rendered, for the plain pass's mask: an index, a text
    /// segment printed as itself that is not an ordinary key (<see cref="Plain"/>) or is one (<see cref="Ordinary"/>), or a
    /// replacement.
    /// </summary>
    private enum SegmentState { Index, Plain, Ordinary, Replaced }

    /// <summary>
    /// D7's key-path text: text segments joined by <c>.</c>, indices <c>[n]</c>, escapes in a key's text; a matching or
    /// undecodable segment <c>[key]</c>, a complex one <c>[complex]</c>, an alias <c>[alias]</c>; the empty path
    /// <c>(root)</c>. <paramref name="keyItem"/> appends a key item's <c>[key]</c>. <paramref name="suffix"/> adds a
    /// location key's <c>@document</c> and <c>~N</c> (generated). Brief B5a, D1 and D2: an ordinary key segment is judged
    /// against secret members only.
    /// </summary>
    public RedactedText KeyPath(KeyPath path, bool keyItem = false, string? suffix = null)
    {
        var parts = new List<RedactedPart>();
        var masked = new StringBuilder();
        var plainMasked = new StringBuilder();
        var segments = path.Segments();
        if (segments.Count == 0 && !keyItem)
        {
            parts.Add(new(RedactedPartKind.Generated, "(root)"));
            return Finish(parts, masked, plainMasked, false, suffix, "[key]");
        }
        var states = new SegmentState[segments.Count];
        for (var i = 0; i < segments.Count; i++)
        {
            var segment = segments[i];
            states[i] = segment.Index is not null ? SegmentState.Index
                : segment.Text is { } text && IsOrdinaryKey(text) is var ordinary && !MatchesSegment(text, ordinary)
                    ? ordinary ? SegmentState.Ordinary : SegmentState.Plain
                    : SegmentState.Replaced;
        }
        var first = true;
        for (var i = 0; i < segments.Count; i++)
        {
            var segment = segments[i];
            if (segment.Index is { } index)
            {
                Add(parts, masked, plainMasked, RedactedPartKind.Generated, $"[{index}]", false);
                first = false;
                continue;
            }
            // D2: a separator is visible to the plain pass only between two non-ordinary segments printed as themselves.
            if (!first)
                Add(parts, masked, plainMasked, RedactedPartKind.Fixed, ".", states[i - 1] is SegmentState.Plain && states[i] is SegmentState.Plain);
            first = false;
            if (states[i] is SegmentState.Plain or SegmentState.Ordinary)
            {
                var visible = states[i] is SegmentState.Plain;
                foreach (var ch in segment.Text!)
                {
                    if (KeyEscapes.Contains(ch))
                        Add(parts, masked, plainMasked, RedactedPartKind.Fixed, "\\", visible);
                    Add(parts, masked, plainMasked, RedactedPartKind.File, ch.ToString(), visible);
                }
            }
            else
            {
                var replacement = segment.Complex ? "[complex]" : segment.Alias ? "[alias]" : "[key]";
                Add(parts, masked, plainMasked, RedactedPartKind.Generated, replacement, false);
            }
        }
        if (keyItem)
        {
            if (!first)
                Add(parts, masked, plainMasked, RedactedPartKind.Fixed, ".", false);
            Add(parts, masked, plainMasked, RedactedPartKind.Generated, "[key]", false);
        }
        return Finish(parts, masked, plainMasked, states.Contains(SegmentState.Plain), suffix, "[key]");
    }

    /// <summary>
    /// Brief B5g (#557), item 0: a key word (or an exclusion word) of an explanation, rendered as a one-segment key path is:
    /// itself, or <c>[key]</c> when D7's comparisons match it (a word equal to or holding a stored value).
    /// </summary>
    public RedactedText KeyWord(string word) => KeyPath(SecretLocator.KeyPath.Root.Append(new KeySegment(word, null)));

    private static void Add(List<RedactedPart> parts, StringBuilder masked, StringBuilder plainMasked, RedactedPartKind kind, string text,
        bool plainVisible)
    {
        if (kind is RedactedPartKind.File && parts.Count > 0 && parts[^1].Kind is RedactedPartKind.File)
            parts[^1] = parts[^1] with { Text = parts[^1].Text + text };
        else
            parts.Add(new(kind, text));
        var shown = kind is RedactedPartKind.File or RedactedPartKind.Fixed;
        masked.Append(shown ? text : Break.ToString());
        plainMasked.Append(shown && plainVisible ? text : Break.ToString());
    }

    /// <summary>The whole re-check (D2's two passes), then <see cref="Validation.TerminalSafeLine"/> per part.</summary>
    private RedactedText Finish(List<RedactedPart> parts, StringBuilder masked, StringBuilder plainMasked, bool runPlain, string? suffix,
        string whole)
    {
        if (parts.Any(p => p.Kind is RedactedPartKind.File) && MatchesWhole(masked.ToString(), plainMasked.ToString(), runPlain))
            parts = [new(RedactedPartKind.Generated, whole)];
        var safe = parts.Select(p => p.Kind is RedactedPartKind.File ? p with { Text = Safe(p.Text) } : p).ToList();
        if (suffix is not null)
            safe.Add(new(RedactedPartKind.Generated, suffix));
        return RedactedText.Factory.Make(safe);
    }

    /// <summary>Brief B5a (#557), D3 rule 2: a pair name that may name a value (a variable's name: digits allowed).</summary>
    private static readonly Regex PairNamePattern = new(@"\A[A-Za-z][A-Za-z0-9]*(?:[._-][A-Za-z0-9]+)*\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    /// <summary>D3 rule 2's cap.</summary>
    public const int PairNameMaxLength = 64;

    /// <summary>
    /// D7's name parts (a key path's segments as name parts, <c>key</c> for a redacted or unprintable segment, an index's
    /// number), each judged, then the whole key-derived part re-checked; a surviving form makes it one <c>key</c>.
    /// Returns the rendered parts (not yet joined to the stem). Brief B5a, D1 and D2: an ordinary key segment (and its
    /// name form) is judged against secret members only. D3: a <c>value</c> with a sibling <c>name:</c> or <c>key:</c>
    /// (<paramref name="pairName"/>) is named after it, in place of its position, when the pair name is shaped like a
    /// variable's name and holds no secret member or stored value, and the whole re-check passes.
    /// </summary>
    public IReadOnlyList<RedactedPart> NameParts(KeyPath path, string? pairName = null)
    {
        var segments = path.Segments();
        if (pairName is not null && UsablePairName(segments, pairName))
        {
            // The path without its last segment (value), and without the index before that.
            var count = segments.Count - 1;
            if (count > 0 && segments[count - 1].Index is not null)
                count--;
            var units = NameUnits(segments.Take(count));
            units.Add((new(RedactedPartKind.File, NameForm(pairName)), SegmentState.Ordinary));
            if (Assemble(units) is { } named)
                return named;
        }
        return Assemble(NameUnits(segments)) ?? [new(RedactedPartKind.Generated, "key")];
    }

    /// <summary>
    /// D3's rules 1 to 3: the last segment is <c>value</c>; the pair name matches <see cref="PairNamePattern"/> within
    /// <see cref="PairNameMaxLength"/>; no secret member and no stored value matches it, raw or in its name form (plain
    /// members are not asked: the pair name's own scalar is normally one). Brief B6d (#580), the owner's decision of
    /// 2026-12-23: judged as a key segment is, a pair name that is not an ordinary key is also refused when a short-inner
    /// member matches it (those alone, not the rest of the plain class).
    /// </summary>
    private bool UsablePairName(IReadOnlyList<KeySegment> segments, string pairName) =>
        segments.Count > 0 && segments[^1].Text is { } last && last.Equals("value", StringComparison.OrdinalIgnoreCase)
        && pairName.Length <= PairNameMaxLength && PairNamePattern.IsMatch(pairName)
        && !MatchesSecret(pairName) && !MatchesSecret(NameForm(pairName))
        && (IsOrdinaryKey(pairName) || (!Matches(pairName, _shortInner) && !Matches(NameForm(pairName), _shortInner)));

    /// <summary>Each segment's name part and how it was rendered.</summary>
    private List<(RedactedPart Part, SegmentState State)> NameUnits(IEnumerable<KeySegment> segments)
    {
        var units = new List<(RedactedPart, SegmentState)>();
        foreach (var segment in segments)
        {
            if (segment.Index is { } index)
            {
                units.Add((new(RedactedPartKind.Generated, index.ToString(System.Globalization.CultureInfo.InvariantCulture)), SegmentState.Index));
                continue;
            }
            if (segment.Text is { } text && IsOrdinaryKey(text) is var ordinary && !MatchesSegment(text, ordinary))
            {
                var part = NamePart(text);
                if (part.Length == 0)
                    units.Add((new(RedactedPartKind.Generated, "x"), SegmentState.Replaced));
                else if (MatchesSegment(part, ordinary))
                    units.Add((new(RedactedPartKind.Generated, "key"), SegmentState.Replaced));
                else
                    units.Add((new(RedactedPartKind.File, part), ordinary ? SegmentState.Ordinary : SegmentState.Plain));
                continue;
            }
            units.Add((new(RedactedPartKind.Generated, "key"), SegmentState.Replaced));
        }
        return units;
    }

    /// <summary>The units joined by <c>-</c>, or null when the whole re-check (D2's two passes) finds a member.</summary>
    private List<RedactedPart>? Assemble(List<(RedactedPart Part, SegmentState State)> units)
    {
        var parts = new List<RedactedPart>();
        var masked = new StringBuilder();
        var plainMasked = new StringBuilder();
        for (var i = 0; i < units.Count; i++)
        {
            var (part, state) = units[i];
            if (i > 0)
            {
                parts.Add(new(RedactedPartKind.Fixed, "-"));
                masked.Append('-');
                plainMasked.Append(units[i - 1].State is SegmentState.Plain && state is SegmentState.Plain ? '-' : Break);
            }
            parts.Add(part);
            masked.Append(part.Kind is RedactedPartKind.File ? part.Text : Break.ToString());
            plainMasked.Append(state is SegmentState.Plain ? part.Text : Break.ToString());
        }
        if (parts.Any(p => p.Kind is RedactedPartKind.File)
            && MatchesWhole(masked.ToString(), plainMasked.ToString(), units.Any(u => u.State is SegmentState.Plain)))
            return null;
        return parts;
    }

    /// <summary>D7's part transformation (the empty result is the caller's <c>x</c>).</summary>
    public static string NamePart(string text) => NameForm(text);

    /// <summary>A name assembled by <see cref="ExtractNaming"/>: its parts, made into one text.</summary>
    internal static RedactedText FromParts(IReadOnlyList<RedactedPart> parts) => RedactedText.Factory.Make(parts);
}
