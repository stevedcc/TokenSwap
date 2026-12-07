using TswapCore.Yaml;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace TswapCore.Markers;

/// <summary>One parsing event, comments never among them. Start/End: a scalar's token span (TryFindScalar with the
/// event's Start.Index and End.Index; the event span would include anchors and tags). A scalar with no token follows
/// T72's rule (YamlScalarReader.cs:247-261): with properties (`key: &amp;a`), zero-width where its last property token
/// ends; otherwise its event's zero-width span, clamped to the text's length. Any other event: its own marks.
/// UTF-16 code units of the text given (the BOM offset added).
/// Line: 1-based, of Start. Parent: the index in Nodes of the enclosing MappingStart or SequenceStart, -1 at document
/// level.</summary>
internal sealed record MarkerYamlNode(ParsingEvent Event, int Start, int End, int Line, int Parent);

/// <summary>One comment from YamlSource.ScanComments: Start/End in the text given (the BOM offset added), Line 1-based,
/// IsInline the library's value (compared by D7, never decided on).</summary>
internal sealed record MarkerYamlComment(int Start, int End, int Line, bool IsInline);

internal sealed record MarkerYamlDocument(IReadOnlyList<MarkerYamlNode> Nodes, IReadOnlyList<MarkerYamlComment> Comments);

/// <summary>
/// Brief T73 (#171), D5: the marker fill's read of a YAML text, in T72's two passes (YamlSource): structure from a
/// comments-off parse, comments from ScanComments after that walk. Throws <see cref="TswapException"/> only, with one
/// of D4.1's fixed texts: no parser message and no exception is ever kept (the input can hold secret values).
/// </summary>
internal static class MarkerYaml
{
    internal const string NotValidText = "The file isn't valid YAML, so its marker words can't be filled; nothing was filled.";
    internal const string TooDeepText = "The file nests deeper than 64 levels; nothing was filled.";
    internal const string IncompleteText =
        "The file's YAML couldn't be read completely, so its marker words can't be filled; nothing was filled.";

    private static TswapException NotValid(int line, int column) =>
        new($"Line {line}, column {column}: the file isn't valid YAML, so its marker words can't be filled; nothing was filled.");

    private static TswapException TooDeep(int line, int column) =>
        new($"Line {line}, column {column}: the file nests deeper than 64 levels; nothing was filled.");

    /// <summary>
    /// YamlSource.WithoutBom; YamlSource.Open (comments off); every event read into Nodes, counting open mappings and
    /// sequences: the MappingStart or SequenceStart that would make them YamlSource.MaxDepth + 1 throws D4.1's depth
    /// refusal. Then, only after that walk ended at StreamEnd without a failure, YamlSource.ScanComments over the same
    /// BOM-stripped text: null throws D4.1's incomplete-read refusal. Every exception is caught where it is raised and
    /// turned into one of D4.1's texts, as YamlScalarReader does (Read :18-36, Walk :80-170), with the same event bound
    /// (8 x length + 64; past it, the not-valid text without a position). Throws TswapException only.
    /// </summary>
    public static MarkerYamlDocument Read(string text)
    {
        TswapException refusal;
        try
        {
            var (bare, offset) = YamlSource.WithoutBom(text);
            var (nodes, failure) = Walk(bare, offset);
            if (failure is not null)
            {
                refusal = failure;
            }
            else
            {
                var comments = YamlSource.ScanComments(bare);
                if (comments is null)
                {
                    refusal = new TswapException(IncompleteText);
                }
                else
                {
                    var read = comments
                        .Select(c => new MarkerYamlComment(checked(c.Start + offset), checked(c.End + offset), c.Line, c.IsInline))
                        .OrderBy(c => c.Start).ToList();
                    return new MarkerYamlDocument(nodes, read);
                }
            }
        }
        catch (Exception)
        {
            refusal = new TswapException(IncompleteText);
        }
        throw refusal;
    }

    /// <summary>A parse-pass exception as D4.1's not-valid text: positioned unless both marks are empty or it isn't a YamlException (YamlScalarReader.ParseFailure).</summary>
    private static TswapException ParseFailure(Exception ex) =>
        ex is YamlException y && !(y.Start.Equals(Mark.Empty) && y.End.Equals(Mark.Empty))
            ? NotValid(checked((int)y.Start.Line), checked((int)y.Start.Column))
            : new TswapException(NotValidText);

    private static (List<MarkerYamlNode> Nodes, TswapException? Failure) Walk(string text, int offset)
    {
        Parser parser;
        SpanRecordingScanner scanner;
        try
        {
            parser = YamlSource.Open(text, out scanner);
        }
        catch (Exception ex)
        {
            return ([], ParseFailure(ex));
        }

        var nodes = new List<MarkerYamlNode>();
        var open = new Stack<int>();
        var bound = 8L * text.Length + 64;
        var events = 0L;
        var streamEnd = false;
        while (true)
        {
            bool moved;
            try
            {
                moved = parser.MoveNext();
            }
            catch (Exception ex)
            {
                return ([], ParseFailure(ex));
            }
            if (!moved)
            {
                // Complete only after the StreamEnd event (T72); the Parser always emits one.
                if (!streamEnd) return ([], new TswapException(IncompleteText));
                break;
            }
            if (++events > bound) return ([], new TswapException(NotValidText));

            ParsingEvent? current;
            try
            {
                current = parser.Current;
            }
            catch (Exception ex)
            {
                return ([], ParseFailure(ex));
            }

            try
            {
                var parent = open.Count > 0 ? open.Peek() : -1;
                switch (current)
                {
                    case null:
                        return ([], new TswapException(IncompleteText));
                    case StreamEnd:
                        streamEnd = true;
                        nodes.Add(Own(current, offset, text.Length, parent));
                        break;
                    case DocumentStart:
                        open.Clear();
                        nodes.Add(Own(current, offset, text.Length, -1));
                        break;
                    case Scalar s:
                        nodes.Add(OfScalar(s, text, offset, scanner, parent));
                        break;
                    case MappingStart or SequenceStart:
                        if (open.Count + 1 > YamlSource.MaxDepth)
                        {
                            // An implicit pair in a flow sequence has no marks (T72, YamlScalarReader.cs:147-153).
                            return ([], current.Start.Equals(Mark.Empty) && current.End.Equals(Mark.Empty)
                                ? new TswapException(TooDeepText)
                                : TooDeep(checked((int)current.Start.Line), checked((int)current.Start.Column)));
                        }
                        nodes.Add(Own(current, offset, text.Length, parent));
                        open.Push(nodes.Count - 1);
                        break;
                    case MappingEnd or SequenceEnd:
                        open.Pop();
                        nodes.Add(Own(current, offset, text.Length, open.Count > 0 ? open.Peek() : -1));
                        break;
                    default:
                        nodes.Add(Own(current, offset, text.Length, parent));
                        break;
                }
            }
            catch (Exception)
            {
                return ([], new TswapException(IncompleteText));
            }
        }
        return (nodes, null);
    }

    /// <summary>A non-scalar event at its own marks, clamped to the text.</summary>
    private static MarkerYamlNode Own(ParsingEvent ev, int offset, int length, int parent) =>
        new(ev, checked((int)Math.Min(ev.Start.Index, length) + offset), checked((int)Math.Min(ev.End.Index, length) + offset),
            checked((int)ev.Start.Line), parent);

    private static MarkerYamlNode OfScalar(Scalar s, string text, int offset, SpanRecordingScanner scanner, int parent)
    {
        int start, end, line;
        if (scanner.TryFindScalar(s.Start.Index, s.End.Index, out var tokenIndex))
        {
            var token = scanner.Tokens[tokenIndex];
            (start, end, line) = (token.Start, token.End, token.Line);
        }
        else if (s.Start.Index != s.End.Index && LastProperty(scanner, s.Start.Index, s.End.Index) is { } p)
        {
            // T72's rule: an empty scalar with properties sits where its last property token ends (`key: &a`).
            (start, end, line) = (p.End, p.End, p.Line);
        }
        else
        {
            // A zero-width event span, clamped to the text (`---⏎` reports a look-ahead mark past it).
            start = end = checked((int)Math.Min(s.Start.Index, text.Length));
            line = checked((int)s.Start.Line);
        }
        return new MarkerYamlNode(s, checked(start + offset), checked(end + offset), line, parent);
    }

    /// <summary>
    /// A copy of T72's private YamlScalarReader.LastProperty (YamlScalarReader.cs:291-301), which T73 may not change:
    /// the last Anchor or Tag token inside [start, end), the scalar event's span.
    /// </summary>
    private static YamlTokenSpan? LastProperty(SpanRecordingScanner scanner, long start, long end)
    {
        for (var i = scanner.Tokens.Count - 1; i >= 0; i--)
        {
            var t = scanner.Tokens[i];
            if (t.Start < start) break;
            if (t.Kind is YamlTokenKind.Anchor or YamlTokenKind.Tag && t.End <= end) return t;
        }
        return null;
    }
}
