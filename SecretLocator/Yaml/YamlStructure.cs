using TswapCore.Extract;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace TswapCore.Yaml;

/// <summary>What a <see cref="YamlNode"/> is: one of the parser's events, by the library's own name.</summary>
public enum YamlNodeKind
{
    StreamStart, StreamEnd, DocumentStart, DocumentEnd, Scalar, Alias, MappingStart, MappingEnd, SequenceStart, SequenceEnd,
}

/// <summary>
/// One event of a YAML text's structure. Start/End are UTF-16 code units of the text given (a BOM counted). A scalar's are
/// its token's: without its anchor and tag. An empty scalar with an anchor or a tag (<c>key: &amp;a</c>) is zero-width where the
/// last of them ends; any other empty scalar is zero-width at its event, at most at the text's end. Any other event has its
/// own marks. No type of the parser's is here, so none is on the library's surface.
/// </summary>
/// <param name="Line">1-based, of <paramref name="Start"/>.</param>
/// <param name="Parent">The index, in <see cref="YamlStructure.Nodes"/>, of the enclosing mapping's or sequence's start; -1 at document level.</param>
public sealed record YamlNode(YamlNodeKind Kind, int Start, int End, int Line, int Parent)
{
    /// <summary>A scalar's decoded value, or the name an alias points at; null for every other kind.</summary>
    public string? Value { get; init; }

    /// <summary>A scalar's style; null for every other kind.</summary>
    public ScannedStyle? Style { get; init; }

    /// <summary>A scalar that is a mapping's key.</summary>
    public bool IsKey { get; init; }

    /// <summary>A mapping or sequence start written in flow style (<c>{</c> or <c>[</c>, or a pair inside <c>[</c>).</summary>
    public bool IsFlow { get; init; }

    public string? Tag { get; init; }

    public string? Anchor { get; init; }

    /// <summary>Positions and kinds only: no value, tag or anchor.</summary>
    public override string ToString() => $"YamlNode({Kind}, [{Start},{End}) line {Line}, parent {Parent})";
}

/// <summary>A comment of a YAML text, from its <c>#</c>: Start/End in the text given (a BOM counted), Line 1-based.</summary>
/// <param name="IsInline">The parser's own flag, for comparing two reads; it isn't always what the text shows, so decide nothing by it.</param>
public sealed record YamlStructureComment(int Start, int End, int Line, bool IsInline);

/// <summary>
/// A YAML text's structure, for a host that rewrites a text and must know what stands where: every event in order, with its
/// parent, and every comment; or <see cref="Failure"/>, with both lists empty. <see cref="YamlScalarReader"/> is the read
/// that gives scalars with their key paths.
/// </summary>
public sealed record YamlStructure(IReadOnlyList<YamlNode> Nodes, IReadOnlyList<YamlStructureComment> Comments, ReadFailure? Failure)
{
    /// <summary>The deepest nesting of mappings and sequences read; one deeper is <see cref="FailureReasons.TooDeep"/>.</summary>
    public const int MaxDepth = YamlSource.MaxDepth;

    public override string ToString() => $"YamlStructure({Nodes.Count} nodes, {Comments.Count} comments, {Failure?.ToString() ?? "read"})";

    /// <summary>
    /// Reads <paramref name="text"/> in the two passes of <see cref="YamlSource"/>: the structure from a comments-off parse,
    /// then, only when that walk reached the stream's end, the comments. Never throws for anything in the text, and keeps no
    /// exception, message or input text in a failure: <see cref="FailureReasons.ParseError"/> when it isn't valid YAML,
    /// <see cref="FailureReasons.TooDeep"/>, or <see cref="FailureReasons.InternalError"/> when it couldn't be read completely.
    /// </summary>
    public static YamlStructure Read(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        try
        {
            var (bare, offset) = YamlSource.WithoutBom(text);
            var (nodes, failure) = Walk(bare, offset);
            if (failure is not null)
                return new YamlStructure([], [], failure);
            if (YamlSource.ScanComments(bare) is not { } comments)
                return Incomplete();
            return new YamlStructure(nodes,
                comments.Select(c => new YamlStructureComment(checked(c.Start + offset), checked(c.End + offset), c.Line, c.IsInline))
                    .OrderBy(c => c.Start).ToList(), null);
        }
        catch (Exception)
        {
            return Incomplete();
        }
    }

    private static YamlStructure Incomplete() => new([], [], new ReadFailure(FailureReasons.InternalError, null, null));

    private static (List<YamlNode> Nodes, ReadFailure? Failure) Walk(string text, int offset)
    {
        Parser parser;
        SpanRecordingScanner scanner;
        try
        {
            parser = YamlSource.Open(text, out scanner);
        }
        catch (Exception ex)
        {
            return ([], YamlSource.ParseFailure(ex));
        }

        var nodes = new List<YamlNode>();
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
                return ([], YamlSource.ParseFailure(ex));
            }
            if (!moved)
            {
                // Complete only after the StreamEnd event (T72); the Parser always emits one.
                if (!streamEnd) return ([], new ReadFailure(FailureReasons.InternalError, null, null));
                break;
            }
            if (++events > bound) return ([], new ReadFailure(FailureReasons.ParseError, null, null));

            ParsingEvent? current;
            try
            {
                current = parser.Current;
            }
            catch (Exception ex)
            {
                return ([], YamlSource.ParseFailure(ex));
            }

            try
            {
                switch (current)
                {
                    case Scalar s:
                        nodes.Add(OfScalar(s, text, offset, scanner, Parent()));
                        break;
                    case MappingStart or SequenceStart:
                        if (open.Count + 1 > YamlSource.MaxDepth)
                            return ([], YamlSource.TooDeep(current));
                        nodes.Add(Start(current, Own(current, offset, text.Length, Parent())));
                        open.Push(nodes.Count - 1);
                        break;
                    case MappingEnd or SequenceEnd:
                        open.Pop();
                        nodes.Add(Own(current, offset, text.Length, Parent()));
                        break;
                    case DocumentStart:
                        open.Clear();
                        nodes.Add(Own(current, offset, text.Length, -1));
                        break;
                    case AnchorAlias a:
                        nodes.Add(Own(a, offset, text.Length, Parent()) with { Value = a.Value.Value });
                        break;
                    case not null:
                        streamEnd |= current is StreamEnd;
                        nodes.Add(Own(current, offset, text.Length, Parent()));
                        break;
                    default:
                        return ([], new ReadFailure(FailureReasons.InternalError, null, null));
                }
            }
            catch (Exception)
            {
                return ([], new ReadFailure(FailureReasons.InternalError, null, null));
            }
        }
        return (nodes, null);

        int Parent() => open.Count > 0 ? open.Peek() : -1;
    }

    private static YamlNodeKind KindOf(ParsingEvent ev) => ev switch
    {
        StreamStart => YamlNodeKind.StreamStart,
        StreamEnd => YamlNodeKind.StreamEnd,
        DocumentStart => YamlNodeKind.DocumentStart,
        DocumentEnd => YamlNodeKind.DocumentEnd,
        AnchorAlias => YamlNodeKind.Alias,
        MappingStart => YamlNodeKind.MappingStart,
        MappingEnd => YamlNodeKind.MappingEnd,
        SequenceStart => YamlNodeKind.SequenceStart,
        SequenceEnd => YamlNodeKind.SequenceEnd,
        // A comments-off parse gives no other event; one it did give makes the read incomplete.
        _ => throw new InvalidOperationException("An event of no known kind."),
    };

    /// <summary>A non-scalar event at its own marks, clamped to the text.</summary>
    private static YamlNode Own(ParsingEvent ev, int offset, int length, int parent) =>
        new(KindOf(ev), checked((int)Math.Min(ev.Start.Index, length) + offset), checked((int)Math.Min(ev.End.Index, length) + offset),
            checked((int)ev.Start.Line), parent);

    private static YamlNode Start(ParsingEvent ev, YamlNode node)
    {
        var start = (NodeEvent)ev;
        return node with
        {
            IsFlow = ev is MappingStart { Style: MappingStyle.Flow } or SequenceStart { Style: SequenceStyle.Flow },
            Tag = start.Tag.IsEmpty ? null : start.Tag.Value,
            Anchor = start.Anchor.IsEmpty ? null : start.Anchor.Value,
        };
    }

    private static YamlNode OfScalar(Scalar s, string text, int offset, SpanRecordingScanner scanner, int parent)
    {
        int start, end, line;
        if (scanner.TryFindScalar(s.Start.Index, s.End.Index, out var tokenIndex))
        {
            var token = scanner.Tokens[tokenIndex];
            (start, end, line) = (token.Start, token.End, token.Line);
        }
        else if (s.Start.Index != s.End.Index && scanner.LastProperty(s.Start.Index, s.End.Index) is { } p)
        {
            // An empty scalar with properties sits where its last property token ends (`key: &a`).
            (start, end, line) = (p.End, p.End, p.Line);
        }
        else
        {
            // A zero-width event span, clamped to the text (`---⏎` reports a look-ahead mark past it).
            start = end = checked((int)Math.Min(s.Start.Index, text.Length));
            line = checked((int)s.Start.Line);
        }
        return new YamlNode(YamlNodeKind.Scalar, checked(start + offset), checked(end + offset), line, parent)
        {
            Value = s.Value,
            Style = YamlScalarReader.MapStyle(s.Style),
            IsKey = s.IsKey,
            Tag = s.Tag.IsEmpty ? null : s.Tag.Value,
            Anchor = s.Anchor.IsEmpty ? null : s.Anchor.Value,
        };
    }
}
