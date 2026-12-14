using System.Text.Json;
using System.Text.RegularExpressions;

namespace TswapCore.Extract;

/// <summary>
/// Brief T72b (#171), D5: rule C, capability URLs. C searches every value scalar's decoded text, not only whole values
/// (a comment's text in D4's three copies, <see cref="Detection.JudgeComment"/>). A URL is any substring starting <c>http://</c> or <c>https://</c>; a host candidate is a
/// dotted run of <c>[A-Za-z0-9-]</c>. The look-behind of the candidate rule is a check of the preceding character in
/// code; the one regular expression is <see cref="RegexOptions.NonBacktracking"/>.
/// </summary>
public static class CapabilityUrls
{
    /// <summary>D5's capability-host list.</summary>
    public static readonly IReadOnlyList<string> Hosts =
    [
        "ntfy.sh", "trycloudflare.com", "ngrok.io", "ngrok.app", "ngrok-free.app", "ngrok-free.dev", "loca.lt", "hooks.slack.com",
        "discord.com", "discordapp.com", "hooks.zapier.com", "nosnch.in", "we.tl", "wetransfer.com", "interact.sh", "oast.fun",
        "oast.live", "oast.me", "oast.online", "oast.pro", "oast.site", "burpcollaborator.net",
    ];

    /// <summary>Hook stems (trigger 2).</summary>
    public static readonly IReadOnlyList<string> HookStems = ["hook", "webhook", "callback", "catch", "trigger"];

    /// <summary>Capability-word stems (trigger 3 and the fallback).</summary>
    public static readonly IReadOnlyList<string> CapabilityStems =
        ["hook", "webhook", "callback", "catch", "trigger", "notif", "notify", "topic", "invite", "shar", "sign", "presign", "capab"];

    private static readonly Regex Candidate = new(@"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private const string UrlEnd = "\"'<>`)]},;";

    /// <summary>A URL found in a text: its span, the authority's span, and the host (normalised; empty when none).</summary>
    public sealed record Url(int Start, int End, int AuthorityStart, int AuthorityEnd, string Host)
    {
        public override string ToString() => $"Url([{Start},{End}))";
    }

    /// <summary>A host candidate: its span and lower-cased text; <see cref="HostLooking"/> when a `/` follows it.</summary>
    public sealed record HostCandidate(int Start, int End, string Text, bool HostLooking)
    {
        public override string ToString() => $"HostCandidate([{Start},{End}), host-looking {HostLooking})";
    }

    /// <summary>The C columns of a value scalar: trigger 1 or 2, trigger 3 only, or the fallback.</summary>
    /// <remarks>Brief B5b (#557), item 3: <paramref name="kHit"/> is whether K hits the scalar (its last key or its pair name).</remarks>
    public static RuleHits Judge(ScannedScalar s, ScalarContext context, bool kHit)
    {
        var capabilityPath = HasCapabilityWord(s.Path);
        if (s.Value is { Length: > 0 } value)
        {
            var (urlOrListed, any) = Triggers(value);
            if (urlOrListed)
                return RuleHits.CapabilityUrl;
            if (capabilityPath && any)
                return RuleHits.CapabilityWord;
        }
        return Fallback(s, kHit) ? RuleHits.Fallback : RuleHits.None;
    }

    /// <summary>Brief B5b (#557), item 3: the fallback's words of the last key, each also with one <c>s</c> added.</summary>
    public static readonly IReadOnlyList<string> FallbackWords =
        ["hook", "webhook", "callback", "topic", "invite", "share", "presign", "presigned", "signature", "capability"];

    /// <summary>Brief B5b (#557), item 3 (owner decision 2026-12-12): the generic last words of the fallback's second branch.</summary>
    public static readonly IReadOnlyList<string> GenericLastWords = ["key", "keys", "value", "data", "cred", "creds"];

    /// <summary>
    /// Brief B5b (#557), item 3: the fallback, for a string scalar with no white space, when the last key has a
    /// <see cref="FallbackWords"/> word (or one with an <c>s</c> added); or when a key above the last key has a
    /// capability word, the last key has a <see cref="GenericLastWords"/> word, and K doesn't hit the scalar.
    /// </summary>
    private static bool Fallback(ScannedScalar s, bool kHit)
    {
        if (!IsStringScalar(s) || s.Value!.Any(char.IsWhiteSpace))
            return false;
        var (last, above) = LastKeyAndAbove(s.Path);
        if (last is null)
            return false;
        var words = KeyWords.Words(last);
        if (words.Any(w => FallbackWords.Contains(w) || (w.Length > 1 && w[^1] == 's' && FallbackWords.Contains(w[..^1]))))
            return true;
        return !kHit && words.Any(GenericLastWords.Contains)
            && above.Any(text => KeyWords.Words(text).Any(w => CapabilityStems.Any(w.StartsWith)));
    }

    /// <summary>The last key's text (index segments skipped, as <see cref="KeyWords.LastKey"/>), and the keys above it.</summary>
    private static (string? Last, List<string> Above) LastKeyAndAbove(KeyPath path)
    {
        var last = KeyWords.LastKey(path);
        var above = new List<string>();
        var found = false;
        for (var node = path; node.Segment is { } segment; node = node.Parent!)
        {
            if (segment.Index is not null)
                continue;
            if (found && segment.Text is { } text)
                above.Add(text);
            found = true;
        }
        return (last, above);
    }

    /// <summary>
    /// Triggers 1 and 2 over one text, and whether it holds anything trigger 3 counts (a URL, a listed host candidate or a
    /// host-looking token).
    /// </summary>
    private static (bool Trigger12, bool Trigger3Holder) Triggers(string text)
    {
        var urls = Urls(text);
        foreach (var url in urls)
            if (IsListed(url.Host) || HasHookPathWord(text, url))
                return (true, true);
        var candidates = Candidates(text);
        if (candidates.Any(c => IsListed(c.Text)))
            return (true, true);
        return (false, urls.Count > 0 || candidates.Any(c => c.HostLooking));
    }

    /// <summary>A comment's trigger-1 matches: each URL whose host is listed, and each listed host candidate.</summary>
    public static IReadOnlyList<(int Start, int End)> CommentMatches(string text)
    {
        var matches = new List<(int, int)>();
        foreach (var url in Urls(text))
            if (IsListed(url.Host))
                matches.Add((url.Start, url.End));
        foreach (var c in Candidates(text))
            if (IsListed(c.Text))
                matches.Add((c.Start, c.End));
        return matches;
    }

    /// <summary>A non-empty string scalar: a JSON string; in YAML, a non-plain scalar or a plain one the resolver doesn't type.</summary>
    internal static bool IsStringScalar(ScannedScalar s)
    {
        if (s.Value is not { Length: > 0 } value)
            return false;
        if (s.JsonType is { } type)
            return type is JsonTokenType.String;
        return s.Style is not ScannedStyle.Plain || !PlainScalarTypes.IsTyped(value);
    }

    /// <summary>Any word (D3's) of any <see cref="KeySegment.Text"/> of the path starts with a capability-word stem.</summary>
    public static bool HasCapabilityWord(KeyPath path) =>
        path.Segments().Any(seg => seg.Text is { } text && KeyWords.Words(text).Any(w => CapabilityStems.Any(w.StartsWith)));

    /// <summary>Listed: equal to an entry, or ending in `.` plus one.</summary>
    public static bool IsListed(string host) =>
        host.Length > 0 && Hosts.Any(h => host == h || host.EndsWith("." + h, StringComparison.Ordinal));

    /// <summary>Every URL in a text (`http://` or `https://`, ignoring case, to D5's end characters).</summary>
    public static IReadOnlyList<Url> Urls(string text)
    {
        var urls = new List<Url>();
        var i = 0;
        while (i < text.Length)
        {
            var at = IndexOfScheme(text, i, out var schemeLength);
            if (at < 0)
                break;
            var end = at + schemeLength;
            while (end < text.Length && !char.IsWhiteSpace(text[end]) && !UrlEnd.Contains(text[end]))
                end++;
            var authorityStart = at + schemeLength;
            var authorityEnd = authorityStart;
            while (authorityEnd < end && text[authorityEnd] is not ('/' or '\\' or '?' or '#'))
                authorityEnd++;
            urls.Add(new Url(at, end, authorityStart, authorityEnd, HostOf(text[authorityStart..authorityEnd])));
            i = Math.Max(end, at + 1);
        }
        return urls;
    }

    private static int IndexOfScheme(string text, int from, out int length)
    {
        var http = text.IndexOf("http://", from, StringComparison.OrdinalIgnoreCase);
        var https = text.IndexOf("https://", from, StringComparison.OrdinalIgnoreCase);
        if (https >= 0 && (http < 0 || https <= http))
        {
            length = 8;
            return https;
        }
        length = 7;
        return http;
    }

    /// <summary>
    /// D5's host: percent-decoded once, the three ideographic full stops read as `.`, lower-cased, user info and port
    /// removed (a <c>[…]</c> literal keeps its brackets), every trailing `.` stripped.
    /// </summary>
    internal static string HostOf(string authority)
    {
        var host = IdeographicDots(ValueShapes.PercentDecodeOnce(authority).Text).ToLowerInvariant();
        var at = host.LastIndexOf('@');
        if (at >= 0)
            host = host[(at + 1)..];
        var colon = host.LastIndexOf(':');
        if (colon >= 0 && host[(colon + 1)..].All(char.IsAsciiDigit) && (!host.StartsWith('[') || colon > host.LastIndexOf(']')))
            host = host[..colon];
        return host.TrimEnd('.');
    }

    internal static string IdeographicDots(string text) => text.Replace('。', '.').Replace('．', '.').Replace('｡', '.');

    /// <summary>Host candidates in a copy of the text with ideographic full stops read as `.` (same length, so offsets hold).</summary>
    public static IReadOnlyList<HostCandidate> Candidates(string text)
    {
        var dotted = IdeographicDots(text);
        var candidates = new List<HostCandidate>();
        foreach (Match m in Candidate.Matches(dotted))
        {
            if (m.Index > 0 && (char.IsAsciiLetterOrDigit(dotted[m.Index - 1]) || dotted[m.Index - 1] == '-'))
                continue;
            var end = m.Index + m.Length;
            candidates.Add(new HostCandidate(m.Index, end, m.Value.ToLowerInvariant(), end < dotted.Length && dotted[end] == '/'));
        }
        return candidates;
    }

    /// <summary>Trigger 2: a path segment of the URL, percent-decoded once and lower-cased, with a word starting with a hook stem.</summary>
    private static bool HasHookPathWord(string text, Url url)
    {
        var pathEnd = url.AuthorityEnd;
        while (pathEnd < url.End && text[pathEnd] is not ('?' or '#'))
            pathEnd++;
        var path = text[url.AuthorityEnd..pathEnd];
        foreach (var segment in path.Split('/', '\\'))
        {
            var decoded = ValueShapes.PercentDecodeOnce(segment).Text.ToLowerInvariant();
            if (SegmentWords(decoded).Any(w => HookStems.Any(w.StartsWith)))
                return true;
        }
        return false;
    }

    /// <summary>D5's split of a path segment: on every character outside <c>[a-z0-9]</c>.</summary>
    public static IEnumerable<string> SegmentWords(string segment) =>
        Regex.Split(segment, "[^a-z0-9]+", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking).Where(w => w.Length > 0);
}
