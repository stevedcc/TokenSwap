using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace TswapCore.Markers;

/// <summary>
/// Brief T73 (#171), D4, D6 and D7: the YAML engine. It fills a file whose markers carry words (and its wordless markers
/// with it): every marker a comment after an empty quoted value on its key's line, every value written in its word's
/// style, the result re-read and compared with the original, and nothing filled, warned or reported unless every step
/// passes. A refusal names lines, markers, tokens and fields only, never a value.
/// </summary>
internal static class MarkerFill
{
    /// <summary>D4.0: the most characters of text the engine reads (4 MiB, the design's cap for the files extract reads).</summary>
    public const int MaxLength = 4 * 1048576;

    internal const string SizeText = "The file is larger than 4 MiB, too large for marker words; nothing was filled.";

    // P4: YAML 1.2's c-indicators, none of which may start a plain value here (a leading ':' is refused as well, my call
    // in the brief, beyond the design's row).
    private const string Indicators = "-?:,[]{}#&*!|>'\"%@`";

    /// <summary>
    /// D6, block context only: P1 not empty; P2 no control character (Apply.IsControlCharacter), U+FEFF or lone
    /// surrogate; P3 no white space first or last; P4 no c-indicator first; P5 no '#' after white space, no ':' before
    /// white space, no ':' last. A pre-filter: the re-parse (D7) decides.
    /// </summary>
    public static bool PlainSafe(string value)
    {
        if (value.Length == 0) return false;
        if (!SingleSafe(value)) return false;
        if (char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1])) return false;
        if (Indicators.Contains(value[0])) return false;
        if (value[^1] == ':') return false;
        for (var i = 1; i < value.Length; i++)
        {
            if (value[i] == '#' && char.IsWhiteSpace(value[i - 1])) return false;
            if (value[i - 1] == ':' && char.IsWhiteSpace(value[i])) return false;
        }
        return true;
    }

    /// <summary>D6: P2 alone (the empty value allowed): what a single-quoted scalar can carry exactly.</summary>
    public static bool SingleSafe(string value) =>
        !value.Any(c => Apply.IsControlCharacter(c) || c == '\uFEFF') && UnicodeText.FindLoneSurrogate(value) is null;

    /// <summary>
    /// One write: the placeholder's span in the original text, the text written over it (quotes included), the style
    /// it reads back as, and the value it must read back as.
    /// </summary>
    internal sealed record FillTarget(int Start, int End, string Written, ScalarStyle Style, string Value);

    private sealed record Marker(int Line, string Tail, MarkerSyntax.ParsedMarker Parsed, int CommentStart, string RestOfLine);

    private static readonly Regex KeyBefore = new(@":[ \t]*\z");

    /// <summary>Brief B5c D2: an env placeholder's decoded value, the variable's name and '=' with nothing after.</summary>
    private static readonly Regex EnvPlaceholderValue = new(@"\A[A-Za-z_][A-Za-z0-9_.-]*=\z", RegexOptions.CultureInvariant);

    internal static string StructureRefusal(int line, string tail) =>
        $"Line {line}: filling '# tswap: {Validation.Printable(tail)}' changed the file's structure; nothing was filled.";

    /// <summary>Brief B3a (#171), D7: the three style refusals, typed when <paramref name="typed"/> (FillInserted), as T73 throws them otherwise.</summary>
    private static TswapException Style(string message, bool typed) => typed ? new MarkerStyleException(message) : new TswapException(message);

    private static TswapException PlainRefusal(int line, string tail, string token, string plainType, bool typed = false) =>
        Style($"Line {line}: '# tswap: {Validation.Printable(tail)}': the value of '{token}' can't be written exactly as a plain " +
            $"YAML scalar of its plain-type ({plainType}) in both YAML 1.2 and 1.1, so nothing was filled. Drop ':plain' to " +
            "fill it quoted ('single' always reads as a string), or store a value of that type.", typed);

    private static TswapException SingleRefusal(int line, string tail, string token, bool typed = false) =>
        Style($"Line {line}: '# tswap: {Validation.Printable(tail)}': the value of '{token}' can't be written exactly as a " +
            "single-quoted YAML scalar (no line breaks, tabs or control characters), so nothing was filled. Drop ':single' " +
            "to fill it double-quoted.", typed);

    /// <summary>Brief B5c D2: the env marker's two style refusals (typed under FillInserted, as T73's).</summary>
    private static TswapException EnvPlainRefusal(int line, string tail, string token, bool typed = false) =>
        Style($"Line {line}: '# tswap: {Validation.Printable(tail)}': the value of '{token}' can't be written exactly inside this " +
            $"unquoted list entry, so nothing was filled. Quote the entry (- \"NAME=\"  # tswap: {Validation.Printable(tail)}) to fill it double-quoted.", typed);

    private static TswapException EnvSingleRefusal(int line, string tail, string token, bool typed = false) =>
        Style($"Line {line}: '# tswap: {Validation.Printable(tail)}': the value of '{token}' can't be written exactly inside this " +
            "single-quoted list entry (no line breaks, tabs or control characters), so nothing was filled. Use double quotes " +
            $"(- \"NAME=\"  # tswap: {Validation.Printable(tail)}).", typed);

    /// <summary>
    /// Brief B5c D2: the pre-filter for a value appended to an unquoted list entry: not empty, no line break, control
    /// character, U+FEFF or lone surrogate (<see cref="SingleSafe"/>), not ending in white space or ':', no " #" or ": ",
    /// and in a flow sequence none of ",[]{}". The re-parse (Verify) decides the rest.
    /// </summary>
    internal static bool EnvPlainSafe(string value, bool flow)
    {
        if (value.Length == 0 || !SingleSafe(value)) return false;
        if (char.IsWhiteSpace(value[^1]) || value[^1] == ':') return false;
        if (value.Contains(" #", StringComparison.Ordinal) || value.Contains(": ", StringComparison.Ordinal)) return false;
        if (flow && value.AsSpan().ContainsAny(",[]{}")) return false;
        return true;
    }

    /// <summary>
    /// D4: fills <paramref name="content"/> (decoded text, a BOM kept) and returns it, with the report rows for run's
    /// redaction (token, value, written form without its outer quotes) in file order. Writes the space-form and burned
    /// warnings only once everything passed.
    /// </summary>
    public static (string Content, List<(string Token, string Raw, string Written)> Applied) Fill(
        string content, ISecretLookup db, TextWriter warnings) => Core(content, db, warnings, null);

    /// <summary>
    /// Brief B3a (#171), D7: <see cref="Fill"/> restricted to the markers whose comment starts at an offset in
    /// <paramref name="markerStarts"/> (the markers extract inserted): step 2 skips every other comment, step 3's safety
    /// net runs only on those markers' lines, and no warning is written. The three style refusals throw
    /// <see cref="MarkerStyleException"/>; every other failure throws what <see cref="Fill"/> throws.
    /// </summary>
    internal static string FillInserted(string content, IReadOnlySet<int> markerStarts, ISecretLookup lookup) =>
        Core(content, lookup, TextWriter.Null, markerStarts).Content;

    /// <summary>The one engine of <see cref="Fill"/> (<paramref name="only"/> null) and <see cref="FillInserted"/>.</summary>
    private static (string Content, List<(string Token, string Raw, string Written)> Applied) Core(
        string content, ISecretLookup db, TextWriter warnings, IReadOnlySet<int>? only)
    {
        var typed = only is not null;
        // 0. Size.
        if (content.Length > MaxLength)
            throw new TswapException(SizeText);

        // 1. Read.
        var doc = MarkerYaml.Read(content);
        var bomOffset = content.Length > 0 && content[0] == '\uFEFF' ? 1 : 0;

        // 2. Markers are comments.
        var markers = new List<Marker>();
        foreach (var c in doc.Comments)
        {
            if (only is not null && !only.Contains(c.Start))
                continue;
            var lineStart = Math.Max(LineStart(content, c.Start), bomOffset);
            if (!content.AsSpan(lineStart, c.Start - lineStart).ContainsAnyExcept(" \t"))
                continue;
            if (MarkerSyntax.MarkerShaped.Match(content, c.Start, c.End - c.Start) is not { Success: true } prefix
                || prefix.Index != c.Start)
                continue;
            var line = content[lineStart..LineEnd(content, c.Start)];
            var first = MarkerSyntax.AnyMarker.Match(line);
            if (!first.Success || lineStart + first.Index != c.Start)
                continue;
            if (MarkerSyntax.DottedMarker.Match(line, first.Index) is { Success: true } dotted && dotted.Index == first.Index)
                throw Apply.DottedRefusal(dotted, c.Line);
            var tail = first.Groups[1].Value;
            var parsed = MarkerSyntax.Parse(tail, out var problem)
                         ?? throw new TswapException(MarkerSyntax.Refusal(tail, c.Line, problem!));
            if (parsed.Words.Contains("json"))
                throw new TswapException(
                    $"Line {c.Line}: '# tswap: {Validation.Printable(tail)}': ':json' marks a JSON file's marker; this file is read as YAML, so nothing was filled.");
            markers.Add(new Marker(c.Line, tail, parsed, c.Start, line[(first.Index + first.Length)..]));
        }

        // 3. Safety net: every marker-shaped match on every line starts exactly where a marker comment starts.
        var starts = markers.Select(m => m.CommentStart).ToHashSet();
        var at = 0;
        var lineNumber = 1;
        foreach (var line in content.Split('\n'))
        {
            // B3a: FillInserted checks only the lines of the markers it fills.
            if (only is not null && !starts.Any(st => st >= at && st <= at + line.Length))
            {
                at += line.Length + 1;
                lineNumber++;
                continue;
            }
            foreach (var regex in new[] { MarkerSyntax.AnyMarker, MarkerSyntax.DottedMarker })
                foreach (Match m in regex.Matches(line))
                    if (!starts.Contains(at + m.Index))
                        throw new TswapException(
                            $"Line {lineNumber}: '# tswap:' text that isn't a marker comment after a value (inside a value, a second marker in one comment, or a comment on its own line); nothing was filled.");
            at += line.Length + 1;
            lineNumber++;
        }

        // 4. Targets.
        var scalars = doc.Nodes.Select((n, i) => (Node: n, Index: i)).Where(x => x.Node.Event is Scalar).ToList();
        var placeholders = new List<MarkerYamlNode>();
        foreach (var marker in markers)
        {
            MarkerYamlNode? target = null;
            foreach (var (node, _) in scalars)
                if (node.End <= marker.CommentStart && (target is null || node.End >= target.End))
                    target = node;
            if (marker.Parsed.Words.Contains("env"))
            {
                // Brief B5c D2: an env marker's placeholder is a list entry ending in '=' (never today's rule).
                if (!IsEnvPlaceholder(content, doc, target, marker.CommentStart))
                    throw new TswapException(
                        $"Line {marker.Line}: '# tswap: {Validation.Printable(marker.Tail)}' must follow a list entry ending in '=' on its line (- NAME=  # tswap: {Validation.Printable(marker.Tail)}); nothing was filled.");
            }
            else if (!IsPlaceholder(content, doc, target, marker.CommentStart))
                throw new TswapException(
                    $"Line {marker.Line}: '# tswap: {Validation.Printable(marker.Tail)}' must follow an empty quoted value after 'key:' on its line (key: \"\"  # tswap: {Validation.Printable(marker.Tail)}); nothing was filled.");
            placeholders.Add(target!);
        }

        // 5. Values.
        var targets = new List<FillTarget>();
        var reports = new List<(string Token, string Raw, string Written)>();
        var burned = new List<bool>();
        var plainTypes = new List<string?>();
        for (var i = 0; i < markers.Count; i++)
        {
            var (line, tail, parsed, _, _) = markers[i];
            var token = parsed.Token;
            if (!db.Contains(parsed.Name))
            {
                db.ThrowIfUnreadable(parsed.Name);
                throw new Exception($"Secret '{parsed.Name}' not found (line {line})");
            }
            var where = $" (line {line})";
            if (parsed.Suffix == "previous" && !db.HasPreviousValue(parsed.Name))
                db.ResolveToken(token, where); // throws the "no previous value" text

            var placeholder = placeholders[i];
            string written, form;
            ScalarStyle style;
            string? plainType = null;
            string value;
            if (parsed.Words.Contains("env"))
            {
                // Brief B5c D2: the value goes after '=' inside the entry, in the entry's own quoting.
                var entry = (Scalar)placeholder.Event;
                var raw = content[placeholder.Start..placeholder.End];
                style = entry.Style;
                value = db.ResolveToken(token, where);
                switch (style)
                {
                    case ScalarStyle.Plain:
                        if (!EnvPlainSafe(value, IsInFlowSequence(doc, placeholder)))
                            throw EnvPlainRefusal(line, tail, token, typed);
                        form = value;
                        written = raw + value;
                        break;
                    case ScalarStyle.SingleQuoted:
                        if (!SingleSafe(value))
                            throw EnvSingleRefusal(line, tail, token, typed);
                        form = value.Replace("'", "''");
                        written = raw[..^1] + form + "'";
                        break;
                    default:
                        form = Apply.EscapeForDoubleQuotes(value);
                        written = raw[..^1] + form + "\"";
                        break;
                }
                targets.Add(new FillTarget(placeholder.Start, placeholder.End, written, style, entry.Value + value));
                reports.Add((token, value, form));
                burned.Add(db.IsBurnedToken(token));
                plainTypes.Add(null);
                continue;
            }
            if (parsed.Words.Contains("plain"))
            {
                // The field first, metadata only: a marker refused for it decrypts nothing (D4.5).
                plainType = db.FieldValue(parsed.Name, Fields.FieldRules.PlainTypeField);
                if (plainType is null)
                    throw new TswapException(
                        $"Line {line}: '# tswap: {Validation.Printable(tail)}': '{parsed.Name}' has no plain-type field, so its value can't be written unquoted; nothing was filled. Set it with 'tswap field set {parsed.Name} plain-type=…' (docs/commands.md, \"Marker words\").");
                if (!YamlTypes.TryParsePlainType(plainType, out _, out _))
                    throw new TswapException(
                        $"Line {line}: '# tswap: {Validation.Printable(tail)}': '{parsed.Name}' has the field plain-type '{Fields.FieldRules.Escape(plainType)}', which tswap can't read, so its value can't be written unquoted; nothing was filled. Fix it with 'tswap field set {parsed.Name} plain-type=…'.");
                value = db.ResolveToken(token, where);
                if (!YamlTypes.FitsPlain(value, plainType))
                    throw PlainRefusal(line, tail, token, plainType, typed);
                (written, form, style) = (value, value, ScalarStyle.Plain);
            }
            else if (parsed.Words.Contains("single"))
            {
                value = db.ResolveToken(token, where);
                if (!SingleSafe(value))
                    throw SingleRefusal(line, tail, token, typed);
                form = value.Replace("'", "''");
                (written, style) = ($"'{form}'", ScalarStyle.SingleQuoted);
            }
            else
            {
                // No word: exactly today's fill for that placeholder.
                value = db.ResolveToken(token, where);
                if (content[placeholder.Start] == '\'' && !Apply.HasControlCharacter(value))
                {
                    form = value.Replace("'", "''");
                    (written, style) = ($"'{form}'", ScalarStyle.SingleQuoted);
                }
                else
                {
                    form = Apply.EscapeForDoubleQuotes(value);
                    (written, style) = ($"\"{form}\"", ScalarStyle.DoubleQuoted);
                }
            }
            targets.Add(new FillTarget(placeholder.Start, placeholder.End, written, style, value));
            reports.Add((token, value, form));
            burned.Add(db.IsBurnedToken(token));
            plainTypes.Add(plainType);
        }

        // 6. Write, last span first.
        var filled = Write(content, targets);

        // 7. Verify.
        var culprit = Verify(content, filled, targets);
        if (culprit >= 0)
        {
            var (line, tail, parsed, _, _) = markers[culprit];
            if (parsed.Words.Contains("env"))
            {
                // Brief B5c D2: by the placeholder's style; double-quoted gives the structure text.
                if (targets[culprit].Style == ScalarStyle.Plain)
                    throw EnvPlainRefusal(line, tail, parsed.Token, typed);
                if (targets[culprit].Style == ScalarStyle.SingleQuoted)
                    throw EnvSingleRefusal(line, tail, parsed.Token, typed);
                throw Style(StructureRefusal(line, tail), typed);
            }
            if (parsed.Words.Contains("plain"))
                throw PlainRefusal(line, tail, parsed.Token, plainTypes[culprit]!, typed);
            if (parsed.Words.Contains("single"))
                throw SingleRefusal(line, tail, parsed.Token, typed);
            throw Style(StructureRefusal(line, tail), typed);
        }

        // 8. Only then: the warnings, in file order.
        for (var i = 0; i < markers.Count; i++)
        {
            var m = markers[i];
            if (MarkerSyntax.SpaceFormWarning(m.Tail, m.RestOfLine, m.Line) is { } spaceForm)
                warnings.WriteLine(spaceForm);
            if (burned[i])
                warnings.WriteLine($"Warning: Secret '{m.Parsed.Token}' is burned (line {m.Line}) — applying anyway; {Apply.BurnedAdvice(db, m.Parsed.Token)}");
        }
        return (filled, reports);
    }

    /// <summary>D4.4: an empty quoted value, no properties, a block-mapping value, after 'key:' on its line, only spaces or tabs to the comment.</summary>
    private static bool IsPlaceholder(string content, MarkerYamlDocument doc, MarkerYamlNode? node, int commentStart)
    {
        if (node?.Event is not Scalar { IsKey: false, Value.Length: 0 } s
            || s.Style is not (ScalarStyle.DoubleQuoted or ScalarStyle.SingleQuoted)
            || !s.Anchor.IsEmpty || !s.Tag.IsEmpty)
            return false;
        if (node.Parent < 0 || doc.Nodes[node.Parent].Event is not MappingStart { Style: MappingStyle.Block })
            return false;
        var lineStart = LineStart(content, node.Start);
        if (!KeyBefore.IsMatch(content.AsSpan(lineStart, node.Start - lineStart).ToString()))
            return false;
        return !content.AsSpan(node.End, commentStart - node.End).ContainsAnyExcept(" \t");
    }

    /// <summary>
    /// Brief B5c D2: an env placeholder. A value scalar with no anchor or tag, plain or quoted, in a block or flow
    /// sequence, whose decoded value is a variable's name and '=' with nothing after, ending on the comment's line with
    /// only spaces or tabs (and in a flow sequence ',', ']' and '}') before the comment.
    /// </summary>
    private static bool IsEnvPlaceholder(string content, MarkerYamlDocument doc, MarkerYamlNode? node, int commentStart)
    {
        if (node?.Event is not Scalar { IsKey: false } s
            || s.Style is not (ScalarStyle.Plain or ScalarStyle.SingleQuoted or ScalarStyle.DoubleQuoted)
            || !s.Anchor.IsEmpty || !s.Tag.IsEmpty)
            return false;
        if (node.Parent < 0 || doc.Nodes[node.Parent].Event is not SequenceStart)
            return false;
        if (!EnvPlaceholderValue.IsMatch(s.Value))
            return false;
        var between = content.AsSpan(node.End, commentStart - node.End);
        return IsInFlowSequence(doc, node) ? !between.ContainsAnyExcept(" \t,]}") : !between.ContainsAnyExcept(" \t");
    }

    private static bool IsInFlowSequence(MarkerYamlDocument doc, MarkerYamlNode node) =>
        node.Parent >= 0 && doc.Nodes[node.Parent].Event is SequenceStart { Style: SequenceStyle.Flow };

    private static bool IsBreak(char c) => c is '\n' or '\r' or '\u0085' or '\u2028' or '\u2029';

    /// <summary>The start of <paramref name="index"/>'s line: after the last line break YamlDotNet counts before it.</summary>
    private static int LineStart(string text, int index)
    {
        var i = index;
        while (i > 0 && !IsBreak(text[i - 1])) i--;
        return i;
    }

    private static int LineEnd(string text, int index)
    {
        var i = index;
        while (i < text.Length && !IsBreak(text[i])) i++;
        return i;
    }

    private static string Write(string original, IEnumerable<FillTarget> targets)
    {
        var text = original;
        foreach (var t in targets.OrderByDescending(t => t.Start))
            text = string.Concat(text.AsSpan(0, t.Start), t.Written, text.AsSpan(t.End));
        return text;
    }

    /// <summary>
    /// D7: the index of the first target whose fill alone fails (the whole fill first; then each target alone, in file
    /// order; the first marker when none fails alone), or -1 when <paramref name="filled"/> verifies. Any refusal from
    /// re-reading is a failure, its text dropped.
    /// </summary>
    internal static int Verify(string original, string filled, IReadOnlyList<FillTarget> targets)
    {
        MarkerYamlDocument before;
        try
        {
            before = MarkerYaml.Read(original);
        }
        catch (TswapException)
        {
            return targets.Count > 0 ? 0 : -1;
        }
        if (Holds(original, before, filled, targets))
            return -1;
        for (var i = 0; i < targets.Count; i++)
            if (!Holds(original, before, Write(original, [targets[i]]), [targets[i]]))
                return i;
        return 0;
    }

    private static string? Anchor(AnchorName a) => a.IsEmpty ? null : a.Value;

    private static string? Tag(TagName t) => t.IsEmpty ? null : t.Value;

    private static bool Holds(string original, MarkerYamlDocument before, string filled, IReadOnlyList<FillTarget> targets)
    {
        MarkerYamlDocument after;
        try
        {
            after = MarkerYaml.Read(filled);
        }
        catch (TswapException)
        {
            return false;
        }

        var byNode = new Dictionary<int, FillTarget>();
        foreach (var t in targets)
        {
            var index = before.Nodes.ToList().FindIndex(n => n.Event is Scalar && n.Start == t.Start && n.End == t.End);
            if (index < 0) return false;
            byNode[index] = t;
        }

        // (a) Events.
        if (before.Nodes.Count != after.Nodes.Count) return false;
        for (var i = 0; i < before.Nodes.Count; i++)
        {
            var (b, a) = (before.Nodes[i], after.Nodes[i]);
            if (b.Event.GetType() != a.Event.GetType()) return false;
            switch (b.Event, a.Event)
            {
                // (b) Scalars.
                case (Scalar s0, Scalar s1):
                    if (s0.IsKey != s1.IsKey || Anchor(s0.Anchor) != Anchor(s1.Anchor) || Tag(s0.Tag) != Tag(s1.Tag) || b.Line != a.Line)
                        return false;
                    if (byNode.TryGetValue(i, out var t))
                    {
                        if (s1.Value != t.Value || s1.Style != t.Style) return false;
                        if (t.Style == ScalarStyle.Plain && filled[a.Start..a.End] != t.Value) return false;
                    }
                    else if (s0.Value != s1.Value || s0.Style != s1.Style)
                    {
                        return false;
                    }
                    break;
                // (c) Collections and aliases.
                case (MappingStart m0, MappingStart m1):
                    if (m0.Style != m1.Style || Anchor(m0.Anchor) != Anchor(m1.Anchor) || Tag(m0.Tag) != Tag(m1.Tag)) return false;
                    break;
                case (SequenceStart q0, SequenceStart q1):
                    if (q0.Style != q1.Style || Anchor(q0.Anchor) != Anchor(q1.Anchor) || Tag(q0.Tag) != Tag(q1.Tag)) return false;
                    break;
                case (AnchorAlias l0, AnchorAlias l1):
                    if (l0.Value.Value != l1.Value.Value) return false;
                    break;
            }
        }

        // (d) Comments.
        if (before.Comments.Count != after.Comments.Count) return false;
        for (var i = 0; i < before.Comments.Count; i++)
        {
            var (b, a) = (before.Comments[i], after.Comments[i]);
            if (original[b.Start..b.End] != filled[a.Start..a.End] || b.Line != a.Line || b.IsInline != a.IsInline)
                return false;
        }

        // (e) Untouched text: the placeholders put back over the written spans give the original.
        var rebuilt = new System.Text.StringBuilder(original.Length);
        var from = 0;
        var shift = 0;
        foreach (var t in targets.OrderBy(t => t.Start))
        {
            var start = t.Start + shift;
            var end = start + t.Written.Length;
            if (start < from || end > filled.Length) return false;
            rebuilt.Append(filled, from, start - from).Append(original, t.Start, t.End - t.Start);
            from = end;
            shift += t.Written.Length - (t.End - t.Start);
        }
        rebuilt.Append(filled, from, filled.Length - from);
        return string.Equals(rebuilt.ToString(), original, StringComparison.Ordinal);
    }

    // D3.2: the text after the prefix and its white space, up to the next white space or '#'.
    private static readonly Regex AfterPrefix = new(@"\A#\s*tswap\s*:\s*([^\s#]*)");

    internal static string JsonTailWithoutName(string value) => AfterPrefix.Match(value).Groups[1].Value;

    /// <summary>D3: a file for the JSON path: a JSON-family name and marker-shaped text on any line.</summary>
    public static bool IsJsonPath(string content, string? fileName) =>
        fileName is not null && CommentlessFiles.ByName(fileName)?.Format == "JSON"
                             && content.Split('\n').Any(l => MarkerSyntax.MarkerShaped.IsMatch(l));
}

/// <summary>
/// Brief B3a (#171), D7: one of <see cref="MarkerFill"/>'s three style refusals (plain, single, structure) met by
/// <see cref="MarkerFill.FillInserted"/>: the value can't be written back in its style. Any other failure is not one.
/// </summary>
public sealed class MarkerStyleException(string message) : TswapException(message);
