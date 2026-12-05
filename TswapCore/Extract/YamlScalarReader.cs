using TswapCore.Yaml;
using YamlDotNet.Core;
using YEvents = YamlDotNet.Core.Events;

namespace TswapCore.Extract;

/// <summary>
/// Brief T72 (#171), D3 and D5: every scalar of a YAML text with its exact span, line, column, key path and position,
/// and its comments. Two passes: the scalars come from a comments-off parse (<see cref="YamlSource.Open"/>), the
/// comments from <see cref="YamlSource.ScanComments"/>, run only after that parse and this walk ended without a failure.
/// Never throws for anything in the input, and keeps no exception, message or input text in a failure.
/// </summary>
public static class YamlScalarReader
{
    /// <summary>Test seam: when set, it is invoked inside the walk, once per event (a fault there is internal-error).</summary>
    internal static Action? WalkFaultForTests;

    public static ReadResult Read(string decoded)
    {
        try
        {
            var (text, offset) = YamlSource.WithoutBom(decoded);
            var walk = Walk(text, offset);
            if (walk.Failure is not null) return walk;
            var comments = YamlSource.ScanComments(text);
            if (comments is null) return ReadResult.Failed(FailureReasons.InternalError);
            var scanned = comments
                .Select(c => new ScannedComment(checked(c.Start + offset), checked(c.End + offset), c.Line, c.Column, c.Text))
                .OrderBy(c => c.Start).ToList();
            return new ReadResult(walk.Scalars, scanned, null);
        }
        catch (Exception)
        {
            return ReadResult.Failed(FailureReasons.InternalError);
        }
    }

    /// <summary>YamlDotNet's ScalarStyle by name: Any and ForcePlain (never emitted by the 18.1.0 parser) are Plain.</summary>
    internal static ScannedStyle MapStyle(ScalarStyle style) => style switch
    {
        ScalarStyle.SingleQuoted => ScannedStyle.SingleQuoted,
        ScalarStyle.DoubleQuoted => ScannedStyle.DoubleQuoted,
        ScalarStyle.Literal => ScannedStyle.Literal,
        ScalarStyle.Folded => ScannedStyle.Folded,
        _ => ScannedStyle.Plain,
    };

    /// <summary>A parse-pass exception as a failure: positioned unless both marks are <see cref="Mark.Empty"/> or it isn't a YamlException.</summary>
    private static ReadResult ParseFailure(Exception ex) =>
        ex is YamlException y && !(y.Start.Equals(Mark.Empty) && y.End.Equals(Mark.Empty))
            ? ReadResult.Failed(FailureReasons.ParseError, checked((int)y.Start.Line), checked((int)y.Start.Column))
            : ReadResult.Failed(FailureReasons.ParseError);

    private sealed class Builder
    {
        public int Start, End, Line, Column, Document;
        public required KeyPath Path;
        public bool IsKey, Empty, DuplicateKey;
        public required string Value;
        public ScannedStyle Style;
        public string? Tag, Anchor, PairName;
        public ScalarPosition Position;

        public ScannedScalar Build() => new(Start, End, Line, Column, Document, Path, IsKey, Value, Empty, Style, Tag, Anchor,
            Position, DuplicateKey, PairName, null);
    }

    private sealed class Frame
    {
        public bool IsMapping, Flow, InComplexKey;
        public required KeyPath Path;
        public int NextIndex;
        public bool ExpectKey = true;
        public KeySegment PendingKey;
        public string? PendingKeyText;
        /// <summary>The mapping's entries in order: the key's text (null unless a scalar key) and its value (null unless a scalar).</summary>
        public List<(string? Key, Builder? Value)>? Entries;
    }

    private static ReadResult Walk(string text, int offset)
    {
        Parser parser;
        SpanRecordingScanner scanner;
        try
        {
            parser = YamlSource.Open(text, out scanner);
        }
        catch (Exception ex)
        {
            return ParseFailure(ex);
        }

        var scalars = new List<Builder>();
        var frames = new Stack<Frame>();
        var document = 0;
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
                return ParseFailure(ex);
            }
            if (!moved)
            {
                // Complete only after the StreamEnd event (PR #516 review, GLM r1 M1); the Parser always emits one.
                if (!streamEnd) return ReadResult.Failed(FailureReasons.InternalError);
                break;
            }
            if (++events > bound) return ReadResult.Failed(FailureReasons.ParseError);

            YEvents.ParsingEvent? current;
            try
            {
                current = parser.Current;
            }
            catch (Exception ex)
            {
                return ParseFailure(ex);
            }

            try
            {
                WalkFaultForTests?.Invoke();
                switch (current)
                {
                    case YEvents.StreamEnd:
                        streamEnd = true;
                        break;
                    case YEvents.DocumentStart:
                        document++;
                        frames.Clear();
                        break;
                    case YEvents.Scalar s:
                        OnScalar(s, text, offset, scanner, frames, document, scalars);
                        break;
                    case YEvents.AnchorAlias:
                        OnNode(frames, isScalar: false, isAlias: true, keyText: null);
                        break;
                    case YEvents.MappingStart or YEvents.SequenceStart:
                        if (frames.Count + 1 > YamlSource.MaxDepth)
                        {
                            // An implicit single-pair mapping in a flow sequence (`[a: b]`) is built without marks
                            // (Mark.Empty): its position is unknown, not line 1, column 1 (PR #516 review, GLM r1 M6).
                            return current.Start.Equals(Mark.Empty) && current.End.Equals(Mark.Empty)
                                ? ReadResult.Failed(FailureReasons.TooDeep)
                                : ReadResult.Failed(FailureReasons.TooDeep, checked((int)current.Start.Line), checked((int)current.Start.Column));
                        }
                        OnCollectionStart(current, frames);
                        break;
                    case YEvents.MappingEnd or YEvents.SequenceEnd:
                        var closed = frames.Pop();
                        if (closed.Entries is not null) FinishMapping(closed.Entries);
                        break;
                }
            }
            catch (Exception)
            {
                return ReadResult.Failed(FailureReasons.InternalError);
            }
        }

        return new ReadResult(scalars.OrderBy(b => b.Start).Select(b => b.Build()).ToList(), [], null);
    }

    /// <summary>Where a node arriving now belongs: its path, and whether it is (part of) a key.</summary>
    private static (KeyPath Path, bool IsKey) Place(Stack<Frame> frames)
    {
        if (frames.Count == 0) return (KeyPath.Root, false);
        var top = frames.Peek();
        if (top.InComplexKey) return (top.Path, true);
        if (!top.IsMapping) return (top.Path.Append(new KeySegment(null, top.NextIndex)), false);
        return top.ExpectKey ? (top.Path, true) : (top.Path.Append(top.PendingKey), false);
    }

    /// <summary>Advances the top frame past a node: a key sets the pending segment, a value records its entry.</summary>
    private static void OnNode(Stack<Frame> frames, bool isScalar, bool isAlias, string? keyText, Builder? value = null)
    {
        if (frames.Count == 0) return;
        var top = frames.Peek();
        if (top.InComplexKey) return;
        if (!top.IsMapping)
        {
            top.NextIndex++;
            return;
        }
        if (top.ExpectKey)
        {
            top.PendingKey = isScalar ? new KeySegment(keyText ?? "", null)
                : isAlias ? new KeySegment(null, null, Alias: true)
                : new KeySegment(null, null, Complex: true);
            top.PendingKeyText = isScalar ? keyText : null;
            top.ExpectKey = false;
        }
        else
        {
            top.Entries!.Add((top.PendingKeyText, value));
            top.ExpectKey = true;
        }
    }

    private static void OnCollectionStart(YEvents.ParsingEvent ev, Stack<Frame> frames)
    {
        var (path, isKey) = Place(frames);
        var parentFlow = frames.Count > 0 && frames.Peek().Flow;
        var ownFlow = ev switch
        {
            YEvents.MappingStart m => m.Style == YEvents.MappingStyle.Flow,
            YEvents.SequenceStart q => q.Style == YEvents.SequenceStyle.Flow,
            _ => false,
        };
        var isMapping = ev is YEvents.MappingStart;
        OnNode(frames, isScalar: false, isAlias: false, keyText: null);
        frames.Push(new Frame
        {
            IsMapping = isMapping,
            Flow = parentFlow || ownFlow,
            InComplexKey = isKey,
            Path = path,
            Entries = isMapping && !isKey ? [] : null,
        });
    }

    private static void OnScalar(YEvents.Scalar s, string text, int offset, SpanRecordingScanner scanner, Stack<Frame> frames,
        int document, List<Builder> scalars)
    {
        var (path, isKey) = Place(frames);
        var top = frames.Count > 0 ? frames.Peek() : null;
        var flow = top?.Flow ?? false;
        var tag = s.Tag.IsEmpty ? null : s.Tag.Value;
        var anchor = s.Anchor.IsEmpty ? null : s.Anchor.Value;

        int start, end, line, column;
        var empty = !scanner.TryFindScalar(s.Start.Index, s.End.Index, out var tokenIndex);
        long emptyAt = 0;
        if (!empty)
        {
            var token = scanner.Tokens[tokenIndex];
            (start, end, line, column) = (token.Start, token.End, token.Line, token.Column);
        }
        else if (s.Start.Index != s.End.Index && LastProperty(scanner, s.Start.Index, s.End.Index) is { } p)
        {
            // An empty scalar with properties: its event spans to the next token (`key: &a`); it sits where its last
            // property token ends.
            emptyAt = p.End;
            start = end = p.End;
            (line, column) = (p.Line, checked(p.Column + (p.End - p.Start)));
        }
        else
        {
            // A zero-width event span, used as it is (clamped to the text: `---⏎` reports a look-ahead mark past it).
            emptyAt = s.Start.Index;
            start = end = checked((int)Math.Min(s.Start.Index, text.Length));
            (line, column) = (checked((int)s.Start.Line), checked((int)s.Start.Column));
        }

        ScalarPosition position;
        if (isKey) position = flow ? ScalarPosition.Flow : ScalarPosition.KeyLine;
        else if (flow) position = ScalarPosition.Flow;
        else if (tag is not null || anchor is not null) position = ScalarPosition.Properties;
        else if (top is null) position = ScalarPosition.DocumentRoot;
        else if (!top.IsMapping) position = ScalarPosition.SequenceEntry;
        else position = AfterValueTokenOnItsLine(scanner, empty, tokenIndex, emptyAt) ? ScalarPosition.KeyLine : ScalarPosition.OwnLine;

        var builder = new Builder
        {
            Start = checked(start + offset),
            End = checked(end + offset),
            Line = line,
            Column = column,
            Document = document,
            Path = path,
            IsKey = isKey,
            Value = s.Value,
            Empty = empty,
            Style = MapStyle(s.Style),
            Tag = tag,
            Anchor = anchor,
            Position = position,
        };
        scalars.Add(builder);
        OnNode(frames, isScalar: true, isAlias: false, keyText: s.Value, value: isKey ? null : builder);
    }

    /// <summary>The last Anchor or Tag token inside [start, end), the scalar event's span.</summary>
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

    /// <summary>
    /// KeyLine (D3): a scalar token whose previous token is the mapping's Value token (`:`) on the same line; an empty
    /// scalar (no token) whose last token ending at or before it, and starting before it, is that Value token.
    /// </summary>
    private static bool AfterValueTokenOnItsLine(SpanRecordingScanner scanner, bool empty, int tokenIndex, long emptyAt)
    {
        var tokens = scanner.Tokens;
        if (!empty)
            return tokenIndex > 0 && tokens[tokenIndex - 1].Kind == YamlTokenKind.Value
                                  && tokens[tokenIndex - 1].Line == tokens[tokenIndex].Line;
        for (var i = tokens.Count - 1; i >= 0; i--)
        {
            var t = tokens[i];
            if (t.Start >= emptyAt || t.End > emptyAt) continue;
            return t.Kind == YamlTokenKind.Value;
        }
        return false;
    }

    /// <summary>Duplicate keys (ordinal) flag their value scalars; a `value` key's scalar gets its first `name`/`key` sibling's value.</summary>
    private static void FinishMapping(List<(string? Key, Builder? Value)> entries)
    {
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var (key, _) in entries)
            if (key is not null) counts[key] = counts.GetValueOrDefault(key) + 1;

        string? pairName = null;
        var hasPair = false;
        foreach (var (key, value) in entries)
        {
            if (key is null || value is null) continue;
            if (key.Equals("name", StringComparison.OrdinalIgnoreCase) || key.Equals("key", StringComparison.OrdinalIgnoreCase))
            {
                pairName = value.Value.Length == 0 ? null : value.Value;
                hasPair = true;
                break;
            }
        }

        foreach (var (key, value) in entries)
        {
            if (key is null || value is null) continue;
            if (counts[key] > 1) value.DuplicateKey = true;
            if (hasPair && key.Equals("value", StringComparison.OrdinalIgnoreCase)) value.PairName = pairName;
        }
    }
}
