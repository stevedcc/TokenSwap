namespace TswapCore.Fingerprints;

/// <summary>
/// #672: text as YAML reads a <c>|</c> block whose lines have indentation of their own: the block's indentation, the same
/// for every line, is taken off and the rest is the value's. The text doesn't say which part is whose, so a caller reads
/// it with each indentation a block in it may have (<see cref="Indentations"/>): that of the block's first line, or the one its
/// header gives (<c>|2-</c>), which a writer adds when the value itself begins with a space.
/// </summary>
/// <remarks>
/// A <em>group</em> is consecutive lines indented at least that far, blank ones included. Only a group with a line indented
/// further, or whose text begins with a tab, is read: in any other the lines have no indentation of their own (<see cref="FoldReading.Literal"/>).
/// </remarks>
public static class BlockView
{
    /// <summary>A line of the text: <c>[Start, Content)</c> its spaces, <c>[Content, Break)</c> the rest, <c>[Break, End)</c> its line break (empty at the text's end).</summary>
    public readonly record struct Line(int Start, int Content, int Break, int End)
    {
        public int Indent => Content - Start;
        public bool IsBlank => Content == Break;
    }

    /// <summary>Consecutive lines <c>[First, Last]</c> of one block or of more.</summary>
    public readonly record struct Group(int First, int Last);

    public static List<Line> Lines(ReadOnlySpan<char> text)
    {
        List<Line> lines = [];
        Lines(text, lines);
        return lines;
    }

    /// <summary>Brief T80, item 5: <see cref="Lines(ReadOnlySpan{char})"/> into <paramref name="lines"/>, cleared first.</summary>
    public static void Lines(ReadOnlySpan<char> text, List<Line> lines)
    {
        lines.Clear();
        for (var at = 0; ;)
        {
            var toBreak = text[at..].IndexOfAny('\r', '\n');
            var end = toBreak < 0 ? text.Length : at + toBreak;
            var spaces = text[at..end].IndexOfAnyExcept(' ');
            var next = toBreak < 0 ? end : end + FoldView.BreakLength(text, end);
            lines.Add(new(at, spaces < 0 ? end : at + spaces, end, next));
            if (toBreak < 0)
                return;
            at = next;
        }
    }

    /// <summary>Every indentation a block in the text may have, each once, with groups to read (<see cref="Groups"/>) or without.</summary>
    public static List<int> Indentations(ReadOnlySpan<char> text, List<Line> lines)
    {
        List<int> result = [];
        Indentations(text, lines, result);
        return result;
    }

    /// <summary>Brief T80, item 5: <see cref="Indentations(ReadOnlySpan{char}, List{Line})"/> into <paramref name="result"/>, cleared first.</summary>
    public static void Indentations(ReadOnlySpan<char> text, List<Line> lines, List<int> result)
    {
        result.Clear();
        foreach (var line in lines)
        {
            if (line.IsBlank)
                continue;
            Add(result, line.Indent);
            for (var indents = new HeaderIndents(text[line.Start..line.Break]); indents.MoveNext();)
                Add(result, indents.Current);
        }

        static void Add(List<int> result, int indent)
        {
            if (indent is > 0 and <= FoldView.RunLimit && !result.Contains(indent))
                result.Add(indent);
        }
    }

    /// <summary>The groups in which a block indented by <paramref name="indent"/> may hold a value with indentation of its own.</summary>
    public static List<Group> Groups(ReadOnlySpan<char> text, List<Line> lines, int indent)
    {
        List<Group> groups = [];
        Groups(text, lines, indent, groups);
        return groups;
    }

    /// <summary>Brief T80, item 5: <see cref="Groups(ReadOnlySpan{char}, List{Line}, int)"/> into <paramref name="groups"/>, cleared first.</summary>
    public static void Groups(ReadOnlySpan<char> text, List<Line> lines, int indent, List<Group> groups)
    {
        groups.Clear();
        for (var i = 0; i < lines.Count; i++)
        {
            if (!Belongs(lines[i], indent))
                continue;
            var first = i;
            var begins = first > 0 && HeaderIndents.Contain(text[lines[first - 1].Start..lines[first - 1].Break], indent);
            var deeper = false;
            for (; i < lines.Count && Belongs(lines[i], indent); i++)
            {
                begins |= !lines[i].IsBlank && lines[i].Indent == indent;
                deeper |= lines[i].Indent > indent || (!lines[i].IsBlank && text[lines[i].Content] == '\t');
            }
            if (begins && deeper)
                groups.Add(new(first, i - 1));
        }
    }

    /// <summary>Whether the line that ends <paramref name="text"/> is the header of a block indented by <paramref name="indent"/>, by its digit.</summary>
    public static bool EndsInHeader(ReadOnlySpan<char> text, int indent) =>
        HeaderIndents.Contain(text[(text.LastIndexOfAny('\r', '\n') + 1)..], indent);

    private static bool Belongs(Line line, int indent) => line.Indent <= FoldView.RunLimit && (line.IsBlank || line.Indent >= indent);

    /// <summary>Writes the group's lines without the block's indentation; returns how many units. The view is never longer than the text.</summary>
    public static int Decode(ReadOnlySpan<char> text, List<Line> lines, Group group, int indent, Span<char> view, Span<int> rawStart, Span<int> rawEnd)
    {
        var count = 0;
        for (var i = group.First; i <= group.Last; i++)
        {
            var line = lines[i];
            for (var at = line.Start + Math.Min(indent, line.Indent); at < line.Break; at++, count++)
                (view[count], rawStart[count], rawEnd[count]) = (text[at], at, at + 1);
            if (line.End > line.Break)
            {
                (view[count], rawStart[count], rawEnd[count]) = ('\n', line.Break, line.End);
                count++;
            }
        }
        return count;
    }

    /// <summary>
    /// What the lines after <paramref name="text"/>, printed so far, need to know of it: the line it ends in, and before it the
    /// header that line may belong to. Both without what makes no difference, so that few of them are distinct.
    /// </summary>
    public static string Head(ReadOnlySpan<char> text) => new HeadBuffer().Head(text).ToString();

    /// <summary>The same for <paramref name="text"/> printed after what gave the head <paramref name="before"/>, without joining long texts.</summary>
    public static string Head(string before, ReadOnlySpan<char> text) => new HeadBuffer().Head(before, text).ToString();

    /// <summary>
    /// Brief T80, item 5: <see cref="Head(ReadOnlySpan{char})"/> and <see cref="Head(string, ReadOnlySpan{char})"/> written into
    /// buffers of its own, reused, so that a head costs no allocation once they are large enough. What a head is joined from
    /// (text of the output, a long line's ends among it) is zeroed after each head; the head's buffer is zeroed where a shorter
    /// head no longer uses it, all of it when it grows and in <see cref="Clear"/>. One per thread: it is not thread-safe.
    /// </summary>
    public sealed class HeadBuffer
    {
        private char[] _head = new char[64], _joined = new char[64];
        private int _headUsed;

        /// <summary>The head of <paramref name="text"/>, valid until the next call.</summary>
        public ReadOnlySpan<char> Head(ReadOnlySpan<char> text)
        {
            var head = new Writer(_head);
            try
            {
                WriteHead(text, ref head);
            }
            finally
            {
                _head = Done(ref head, _head, ref _headUsed);
            }
            return _head.AsSpan(0, _headUsed);
        }

        /// <summary>The head of <paramref name="text"/> printed after what gave <paramref name="before"/>, valid until the next call. <paramref name="before"/> may be the last head.</summary>
        public ReadOnlySpan<char> Head(ReadOnlySpan<char> before, ReadOnlySpan<char> text)
        {
            var start = text.LastIndexOfAny('\r', '\n') + 1;
            var content = text[..start].TrimEnd(" \r\n");
            if (start > 0 && content.ContainsAny('\r', '\n'))
                return Head(text);
            var joined = new Writer(_joined);
            try
            {
                if (start == 0)
                {
                    joined.Append(before);
                    AppendPiece(text, ref joined);
                }
                else
                {
                    if (start - content.Length - text[content.Length..].IndexOfAny('\r', '\n') > FoldView.RunLimit)
                    {
                        var head = new Writer(_head);
                        try
                        {
                            WriteShortened(text[start..], ref head);
                        }
                        finally
                        {
                            _head = Done(ref head, _head, ref _headUsed);
                        }
                        return _head.AsSpan(0, _headUsed);
                    }
                    joined.Append(before);
                    if (!content.IsEmpty)
                        AppendPiece(content, ref joined);
                    joined.Append(text[content.Length..start]);
                    WriteShortened(text[start..], ref joined);
                }
                return Head(joined.Written);
            }
            finally
            {
                // What it was joined from holds the output: zeroed at once (a buffer it outgrew too).
                joined.Written.Clear();
                if (!ReferenceEquals(joined.Buffer, _joined))
                {
                    Array.Clear(_joined);
                    _joined = joined.Buffer;
                }
            }
        }

        /// <summary>Zeroes both buffers.</summary>
        public void Clear()
        {
            Array.Clear(_head);
            Array.Clear(_joined);
            _headUsed = 0;
        }

        /// <summary>For tests: the buffers as they are now.</summary>
        public IEnumerable<char[]> Buffers => [_head, _joined];

        /// <summary>The head's buffer after a write: the part a shorter head no longer uses zeroed, the one it outgrew all of it.</summary>
        private static char[] Done(ref Writer head, char[] old, ref int used)
        {
            if (!ReferenceEquals(head.Buffer, old))
                Array.Clear(old);
            else if (head.Length < used)
                old.AsSpan(head.Length, used - head.Length).Clear();
            used = head.Length;
            return head.Buffer;
        }

        private static void WriteHead(ReadOnlySpan<char> text, ref Writer into)
        {
            var start = text.LastIndexOfAny('\r', '\n') + 1;
            var before = text[..start].TrimEnd(" \r\n");
            var header = before[(before.LastIndexOfAny('\r', '\n') + 1)..];
            // White space a header's line ends in makes no difference: from its line break on.
            var gap = before.Length + Math.Max(0, text[before.Length..].IndexOfAny('\r', '\n'));
            if (new HeaderIndents(header).MoveNext() && text.Length - gap <= FoldView.RunLimit)
            {
                var from = into.Length;
                WriteShortened(header, ref into);
                into.TrimEnd(' ', from);
                into.Append(text[gap..start]);
            }
            WriteShortened(text[start..], ref into);
        }

        /// <summary>
        /// A line's text that may go on from text before it: when long, its ends and whether a comment begins between them. (A
        /// header in the middle, after hundreds of characters and before a long comment, is lost.)
        /// </summary>
        private static void AppendPiece(ReadOnlySpan<char> text, ref Writer into)
        {
            const int Beginning = FoldView.RunLimit + 64, End = 64;
            if (text.Length <= Beginning + End)
            {
                into.Append(text);
                return;
            }
            into.Append(text[..Beginning]);
            into.Append(Comment(text[Beginning..^End]) >= 0 ? " #" : "x");
            into.Append(text[^End..]);
        }

        /// <summary>The line's spaces and <c>- </c>s, one character for its key or text, and what may be the beginning of a header's end.</summary>
        private static void WriteShortened(ReadOnlySpan<char> line, ref Writer into)
        {
            var spaces = line.IndexOfAnyExcept(' ');
            if (spaces < 0)
            {
                into.Fill(' ', Math.Min(line.Length, FoldView.RunLimit + 1));
                return;
            }
            if (spaces > FoldView.RunLimit)
            {
                into.Fill(' ', FoldView.RunLimit + 1);
                into.Append("x");
                return;
            }
            var from = spaces;
            while (from + 1 < line.Length && line[from] == '-' && line[from + 1] == ' ' && from <= FoldView.RunLimit)
            {
                var next = line[(from + 1)..].IndexOfAnyExcept(' ');
                from = next < 0 ? line.Length : from + 1 + next;
            }
            if (from == line.Length || line[from..] is "-")
            {
                into.Append(line);
                return;
            }
            var rest = line[from..];
            var comment = Comment(rest);
            var end = (comment < 0 ? rest : rest[..comment]).TrimEnd(" \t");
            var mark = end.LastIndexOfAny('|', '>');
            var tail = mark >= 0 && end.Length - mark <= HeaderEnd && end[(mark + 1)..].IndexOfAnyExcept("+-123456789") < 0 ? end[mark..] : [];
            // At a mark that begins the text (- |2-) nothing stands before it.
            into.Append(line[..from]);
            into.Append(mark == 0 && tail.Length > 0 ? "" : rest[0] == '#' ? "#" : "x");
            into.Append(tail);
            into.Append(comment >= 0 ? " #" : rest[^1] is ' ' or '\t' ? " " : "");
        }
    }

    /// <summary>Text written into a buffer that grows (to a new one; the caller zeroes the one it outgrew).</summary>
    private ref struct Writer(char[] buffer)
    {
        private readonly char[] _original = buffer;
        public char[] Buffer = buffer;
        public int Length;

        public readonly Span<char> Written => Buffer.AsSpan(0, Length);

        public void Append(ReadOnlySpan<char> text)
        {
            Room(text.Length);
            text.CopyTo(Buffer.AsSpan(Length));
            Length += text.Length;
        }

        public void Fill(char c, int count)
        {
            Room(count);
            Buffer.AsSpan(Length, count).Fill(c);
            Length += count;
        }

        /// <summary>Takes the spaces off the end of what was written from <paramref name="from"/> on.</summary>
        public void TrimEnd(char c, int from)
        {
            while (Length > from && Buffer[Length - 1] == c)
                Buffer[--Length] = '\0';
        }

        private void Room(int more)
        {
            if (Length + more <= Buffer.Length)
                return;
            var grown = new char[Math.Max(Length + more, 2 * Buffer.Length)];
            Buffer.AsSpan(0, Length).CopyTo(grown);
            // One it grew itself is zeroed here; the caller's, by the caller.
            if (!ReferenceEquals(Buffer, _original))
                Array.Clear(Buffer);
            Buffer = grown;
        }
    }

    /// <summary>A mark, a digit and a sign, and one more.</summary>
    private const int HeaderEnd = 4;

    /// <summary>Where a comment begins, at the space or tab before its <c>#</c>, or -1.</summary>
    private static int Comment(ReadOnlySpan<char> line)
    {
        for (var from = 1; from < line.Length;)
        {
            var at = line[from..].IndexOf('#');
            if (at < 0)
                return -1;
            if (line[from + at - 1] is ' ' or '\t')
                return from + at - 1;
            from += at + 1;
        }
        return -1;
    }

    /// <summary>
    /// The indentations the block after a line may have by its header's digit: counted from the line's own indentation, and
    /// from the end of each <c>- </c> it begins with (<c>- - k: |2-</c>). Brief T80, item 5: one at a time, without a list.
    /// </summary>
    private ref struct HeaderIndents
    {
        private readonly ReadOnlySpan<char> _header;
        private readonly int _step;
        private int _column;
        private bool _started;

        public HeaderIndents(ReadOnlySpan<char> line)
        {
            _column = -1;
            var end = line.Length;
            if (Comment(line) is var comment and >= 0)
                end = comment;
            var header = line[..end].TrimEnd(" \t");
            if (header.Length < 2)
                return;
            // The mark, then the digit, with a + or - on either side of it or none.
            var digit = header[^1] is '+' or '-' ? header.Length - 2 : header.Length - 1;
            if (digit < 1)
                return;
            var mark = header[digit - 1] is '+' or '-' && digit == header.Length - 1 ? digit - 2 : digit - 1;
            if (mark < 0 || header[digit] is < '1' or > '9' || header[mark] is not ('|' or '>'))
                return;
            var column = header.IndexOfAnyExcept(' ');
            if (column > FoldView.RunLimit)
                return;
            _header = header;
            (_step, _column) = (header[digit] - '0', column);
        }

        public readonly int Current => _column + _step;

        public bool MoveNext()
        {
            if (_column < 0)
                return false;
            if (!_started)
                return _started = true;
            if (_column + 1 < _header.Length && _header[_column] == '-' && _header[_column + 1] == ' ')
            {
                _column++;
                _column += _header[_column..].IndexOfAnyExcept(' ');
                return true;
            }
            _column = -1;
            return false;
        }

        /// <summary>Whether <paramref name="indent"/> is one of the line's.</summary>
        public static bool Contain(ReadOnlySpan<char> line, int indent)
        {
            for (var indents = new HeaderIndents(line); indents.MoveNext();)
                if (indents.Current == indent)
                    return true;
            return false;
        }
    }
}
