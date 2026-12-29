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
        for (var at = 0; ;)
        {
            var toBreak = text[at..].IndexOfAny('\r', '\n');
            var end = toBreak < 0 ? text.Length : at + toBreak;
            var spaces = text[at..end].IndexOfAnyExcept(' ');
            var next = toBreak < 0 ? end : end + FoldView.BreakLength(text, end);
            lines.Add(new(at, spaces < 0 ? end : at + spaces, end, next));
            if (toBreak < 0)
                return lines;
            at = next;
        }
    }

    /// <summary>Every indentation a block in the text may have, each once, with groups to read (<see cref="Groups"/>) or without.</summary>
    public static List<int> Indentations(ReadOnlySpan<char> text, List<Line> lines)
    {
        List<int> result = [];
        foreach (var line in lines)
        {
            if (line.IsBlank)
                continue;
            Add(line.Indent);
            foreach (var indent in HeaderIndentations(text[line.Start..line.Break]))
                Add(indent);
        }
        return result;

        void Add(int indent)
        {
            if (indent is > 0 and <= FoldView.RunLimit && !result.Contains(indent))
                result.Add(indent);
        }
    }

    /// <summary>The groups in which a block indented by <paramref name="indent"/> may hold a value with indentation of its own.</summary>
    public static List<Group> Groups(ReadOnlySpan<char> text, List<Line> lines, int indent)
    {
        List<Group> groups = [];
        for (var i = 0; i < lines.Count; i++)
        {
            if (!Belongs(lines[i], indent))
                continue;
            var first = i;
            var begins = first > 0 && HeaderIndentations(text[lines[first - 1].Start..lines[first - 1].Break]).Contains(indent);
            var deeper = false;
            for (; i < lines.Count && Belongs(lines[i], indent); i++)
            {
                begins |= !lines[i].IsBlank && lines[i].Indent == indent;
                deeper |= lines[i].Indent > indent || (!lines[i].IsBlank && text[lines[i].Content] == '\t');
            }
            if (begins && deeper)
                groups.Add(new(first, i - 1));
        }
        return groups;
    }

    /// <summary>Whether the line that ends <paramref name="text"/> is the header of a block indented by <paramref name="indent"/>, by its digit.</summary>
    public static bool EndsInHeader(ReadOnlySpan<char> text, int indent) =>
        HeaderIndentations(text[(text.LastIndexOfAny('\r', '\n') + 1)..]).Contains(indent);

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
    public static string Head(ReadOnlySpan<char> text)
    {
        var start = text.LastIndexOfAny('\r', '\n') + 1;
        var before = text[..start].TrimEnd(" \r\n");
        var header = before[(before.LastIndexOfAny('\r', '\n') + 1)..];
        // White space a header's line ends in makes no difference: from its line break on.
        var gap = before.Length + Math.Max(0, text[before.Length..].IndexOfAny('\r', '\n'));
        return HeaderIndentations(header).Count > 0 && text.Length - gap <= FoldView.RunLimit
            ? string.Concat(Shorten(header).TrimEnd(' '), text[gap..start], Shorten(text[start..]))
            : Shorten(text[start..]);
    }

    /// <summary>The same for <paramref name="text"/> printed after what gave the head <paramref name="before"/>, without joining long texts.</summary>
    public static string Head(string before, ReadOnlySpan<char> text)
    {
        var start = text.LastIndexOfAny('\r', '\n') + 1;
        if (start == 0)
            return Head(before + Piece(text));
        var content = text[..start].TrimEnd(" \r\n");
        if (content.ContainsAny('\r', '\n'))
            return Head(text);
        var line = Shorten(text[start..]);
        return start - content.Length - text[content.Length..].IndexOfAny('\r', '\n') > FoldView.RunLimit ? line
            : Head(string.Concat(before, content.IsEmpty ? "" : Piece(content), text[content.Length..start], line));
    }

    /// <summary>
    /// A line's text that may go on from text before it: when long, its ends and whether a comment begins between them. (A header
    /// in the middle, after hundreds of characters and before a long comment, is lost.)
    /// </summary>
    private static string Piece(ReadOnlySpan<char> text)
    {
        const int Beginning = FoldView.RunLimit + 64, End = 64;
        if (text.Length <= Beginning + End)
            return text.ToString();
        return string.Concat(text[..Beginning], Comment(text[Beginning..^End]) >= 0 ? " #" : "x", text[^End..]);
    }

    /// <summary>The line's spaces and <c>- </c>s, one character for its key or text, and what may be the beginning of a header's end.</summary>
    private static string Shorten(ReadOnlySpan<char> line)
    {
        var spaces = line.IndexOfAnyExcept(' ');
        if (spaces < 0)
            return new string(' ', Math.Min(line.Length, FoldView.RunLimit + 1));
        if (spaces > FoldView.RunLimit)
            return new string(' ', FoldView.RunLimit + 1) + "x";
        var from = spaces;
        while (from + 1 < line.Length && line[from] == '-' && line[from + 1] == ' ' && from <= FoldView.RunLimit)
        {
            var next = line[(from + 1)..].IndexOfAnyExcept(' ');
            from = next < 0 ? line.Length : from + 1 + next;
        }
        if (from == line.Length || line[from..] is "-")
            return line.ToString();
        var rest = line[from..];
        var comment = Comment(rest);
        var end = (comment < 0 ? rest : rest[..comment]).TrimEnd(" \t");
        var mark = end.LastIndexOfAny('|', '>');
        var tail = mark >= 0 && end.Length - mark <= HeaderEnd && end[(mark + 1)..].IndexOfAnyExcept("+-123456789") < 0 ? end[mark..] : "";
        // At a mark that begins the text (- |2-) nothing stands before it.
        return string.Concat(line[..from], mark == 0 && tail.Length > 0 ? "" : rest[0] == '#' ? "#" : "x", tail, comment >= 0 ? " #" : rest[^1] is ' ' or '\t' ? " " : "");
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
    /// The indentations the block after <paramref name="line"/> may have by its header's digit: counted from the line's own
    /// indentation, and from the end of each <c>- </c> it begins with (<c>- - k: |2-</c>).
    /// </summary>
    private static List<int> HeaderIndentations(ReadOnlySpan<char> line)
    {
        List<int> result = [];
        var end = line.Length;
        if (Comment(line) is var comment and >= 0)
            end = comment;
        var header = line[..end].TrimEnd(" \t");
        if (header.Length < 2)
            return result;
        // The mark, then the digit, with a + or - on either side of it or none.
        var digit = header[^1] is '+' or '-' ? header.Length - 2 : header.Length - 1;
        if (digit < 1)
            return result;
        var mark = header[digit - 1] is '+' or '-' && digit == header.Length - 1 ? digit - 2 : digit - 1;
        if (mark < 0 || header[digit] is < '1' or > '9' || header[mark] is not ('|' or '>'))
            return result;
        var step = header[digit] - '0';
        var column = header.IndexOfAnyExcept(' ');
        if (column > FoldView.RunLimit)
            return result;
        result.Add(column + step);
        while (column + 1 < header.Length && header[column] == '-' && header[column + 1] == ' ')
        {
            column++;
            column += header[column..].IndexOfAnyExcept(' ');
            result.Add(column + step);
        }
        return result;
    }
}
