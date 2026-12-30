namespace TswapCore.Fingerprints;

/// <summary>Brief T77 (#528): where <see cref="EscapeView"/>'s decoder stands between two characters.</summary>
public enum EscapeStateKind { Text, InEscape, InRun }

/// <summary>
/// The decoder's state between two characters: <see cref="Carried"/> is the escape's characters so far
/// (<see cref="EscapeStateKind.InEscape"/>, at most 9, the first a backslash); <see cref="AfterCr"/> is whether an
/// <see cref="EscapeStateKind.InRun"/>'s last character was a CR (so a line feed next completes that CR LF);
/// <see cref="CrGaveLineFeed"/> is whether that CR ended an empty line, so that its line feed unit began there (#671).
/// </summary>
public readonly record struct EscapeState(EscapeStateKind Kind, string Carried, bool AfterCr, bool CrGaveLineFeed = false)
{
    public static readonly EscapeState Start = new(EscapeStateKind.Text, "", false);
}

/// <summary>
/// Brief T77 (#528): JSON (RFC 8259 section 7) and YAML 1.2.2 double-quoted escapes (section 5.7, [41]-[62]) and YAML's
/// escaped line breaks (section 7.3.1, [112]), decoded once, with each view unit's raw span. It reads arbitrary output,
/// not a document, and never refuses:
/// <list type="bullet">
/// <item>each escape gives its unit(s): <c>\uXXXX</c> its UTF-16 code unit as it is (a lone surrogate included),
/// <c>\UXXXXXXXX</c> the pair above FFFF (both units mapped to the whole escape), <c>\xXX</c> the code point U+00XX;</item>
/// <item>two escapes of programming languages' own strings (#553): <c>\'</c> (Python's repr, PHP's var_export) and
/// <c>\u{X}</c> with 1 to 6 hex digits (Rust's debug format, JavaScript, PHP, Swift, Ruby);</item>
/// <item>a backslash followed by a line break (CR LF, CR, LF, and as PyYAML and libyaml read them NEL, LS and PS)
/// starts a <em>run</em>: spaces and tabs (dropped), empty lines (one LF unit each, mapped to that break; an empty line
/// ending in LS or PS gives that character) and further escaped breaks, up to the first other character. A run gives
/// no other unit, whatever its length;</item>
/// <item>two readings of CR CR LF inside a run (review r1, GLM I1; r2, MiMo F1). The strict reading (the default, the
/// brief's grammar) reads it as two line breaks, as a pipe carries a lone-CR break and a CR LF. The merged reading
/// (<c>mergeCrCrLf</c>) reads a CR straight after a CR, followed by LF, as part of that break, as a PTY's ONLCR prints a
/// child's CR LF; there a CR after a CR at the text's end counts as incomplete for <see cref="IncompleteFrom"/>. The text
/// cannot tell which applies, so <c>run</c>'s matcher decodes both;</item>
/// <item>anything else stays as it is: an unknown escape, too few hex digits, or <c>\U</c> above 10FFFF keeps the
/// backslash and the characters after it as themselves;</item>
/// <item>once: a decoded backslash never starts another escape.</item>
/// </list>
/// A unit's raw span is <c>[rawStart, rawEnd)</c> in the text: a literal character itself, a decoded unit its whole
/// escape, an empty line's LF its break. A unit begun in the start state's carried characters has <c>rawStart</c> -1
/// (and <c>rawEnd</c> 0 when it is a carried character left literal); so has the line feed of an empty line whose CR came
/// before the text and whose LF begins it.
/// </summary>
public static class EscapeView
{
    /// <summary>The most raw characters one view unit comes from: <c>\UXXXXXXXX</c> for a BMP unit.</summary>
    public const int MaxRawPerUnit = 10;

    /// <summary>Brief T77, D5 and D8: the longest escaped-break run a hit may span within the stated bounds (64 KiB).</summary>
    public const int BreakRunLimit = 65_536;

    private const int MaxCarried = MaxRawPerUnit - 1;
    private const int MaxBracedDigits = 6;
    private const char Nel = (char)0x85, Ls = (char)0x2028, Ps = (char)0x2029;

    /// <summary>
    /// D6's gate: whether <paramref name="text"/> holds a backslash followed by a character that can start an escape or
    /// an escaped break, or ends in a backslash.
    /// </summary>
    public static bool HoldsEscape(ReadOnlySpan<char> text)
    {
        for (var i = text.IndexOf('\\'); i >= 0;)
        {
            if (i + 1 == text.Length || StartsEscape(text[i + 1]))
                return true;
            var next = text[(i + 1)..].IndexOf('\\');
            i = next < 0 ? -1 : i + 1 + next;
        }
        return false;
    }

    /// <summary>
    /// Decodes <paramref name="text"/> from <paramref name="start"/>; returns the view's length (at most
    /// <c>start.Carried.Length + text.Length</c>, the size <paramref name="view"/> and the maps need). A unit begun in
    /// <c>start.Carried</c> has <c>rawStart</c> -1 and <c>rawEnd</c> its end in the text (<c>rawEnd</c> 0 for a carried
    /// character left literal, D7). <paramref name="stateCodes"/> (length <c>text.Length + 1</c>) gets the decoder's state
    /// before each raw index and at the end: 0 Text, 1 InRun, 2 InRun with AfterCr, -2 also with CrGaveLineFeed, 3 + e InEscape whose escape began
    /// at raw index e, -1 InEscape continuing <c>start.Carried</c>. <paramref name="allText"/>: whether every code is 0.
    /// </summary>
    public static int Decode(ReadOnlySpan<char> text, EscapeState start, Span<char> view, Span<int> rawStart, Span<int> rawEnd,
        Span<int> stateCodes, out bool allText, bool mergeCrCrLf = false)
    {
        CheckCapacity(text, start, view, rawStart, rawEnd);
        if (stateCodes.Length < text.Length + 1)
            throw new ArgumentException("stateCodes must hold text.Length + 1 codes.", nameof(stateCodes));
        return Core(text, start, new Sink(view, rawStart, rawEnd, write: true), stateCodes, null, out _, out allText, mergeCrCrLf);
    }

    /// <summary>
    /// Brief T77, for <c>run</c>'s matcher: <see cref="Decode(ReadOnlySpan{char}, EscapeState, Span{char}, Span{int}, Span{int}, Span{int}, out bool)"/>
    /// that also gives the escaped-break runs (<see cref="Runs"/>) and <see cref="IncompleteFrom"/> from the same pass;
    /// <paramref name="stateCodes"/> may be empty (no codes recorded).
    /// </summary>
    public static int Decode(ReadOnlySpan<char> text, EscapeState start, Span<char> view, Span<int> rawStart, Span<int> rawEnd,
        Span<int> stateCodes, List<(int Start, int End)>? runs, out int incompleteFrom, out bool allText, bool mergeCrCrLf = false)
    {
        CheckCapacity(text, start, view, rawStart, rawEnd);
        if (!stateCodes.IsEmpty && stateCodes.Length < text.Length + 1)
            throw new ArgumentException("stateCodes must be empty or hold text.Length + 1 codes.", nameof(stateCodes));
        return Core(text, start, new Sink(view, rawStart, rawEnd, write: true), stateCodes, runs, out incompleteFrom, out allText, mergeCrCrLf);
    }

    /// <summary>The state a code from <see cref="Decode(ReadOnlySpan{char}, EscapeState, Span{char}, Span{int}, Span{int}, Span{int}, out bool)"/> stands for at <paramref name="index"/>.</summary>
    public static EscapeState StateFromCode(ReadOnlySpan<char> text, EscapeState start, int index, int code) => code switch
    {
        0 => EscapeState.Start,
        1 => new(EscapeStateKind.InRun, "", false),
        2 => new(EscapeStateKind.InRun, "", true),
        -2 => new(EscapeStateKind.InRun, "", true, CrGaveLineFeed: true),
        -1 => new(EscapeStateKind.InEscape, string.Concat(start.Carried, text[..index]), false),
        >= 3 => new(EscapeStateKind.InEscape, text[(code - 3)..index].ToString(), false),
        _ => throw new ArgumentOutOfRangeException(nameof(code)),
    };

    /// <summary>Convenience for tests: the decoder's state before raw index <paramref name="index"/> (O(len(text))).</summary>
    public static EscapeState StateAt(ReadOnlySpan<char> text, EscapeState start, int index, bool mergeCrCrLf = false)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(index, text.Length);
        var codes = new int[text.Length + 1];
        Core(text, start, default, codes, null, out _, out _, mergeCrCrLf);
        return StateFromCode(text, start, index, codes[index]);
    }

    /// <summary>
    /// D4 step 1: the start of a trailing incomplete escape (a backslash followed to the end by nothing, or by
    /// <c>x</c>, <c>u</c> or <c>U</c> and too few hex digits, or <c>u{</c> without its <c>}</c>; or a complete <c>\u</c>,
    /// <c>\u{}</c> or <c>\U</c> escape of a high
    /// surrogate ending exactly at the end), 0 when it began in <c>start.Carried</c>; or, in the merged reading, a CR after a CR in a
    /// run at the end (it may be the start of a CR CR LF); otherwise <c>text.Length</c>. A trailing run is otherwise never
    /// incomplete.
    /// </summary>
    public static int IncompleteFrom(ReadOnlySpan<char> text, EscapeState start, bool mergeCrCrLf = false)
    {
        Core(text, start, default, [], null, out var incompleteFrom, out _, mergeCrCrLf);
        return incompleteFrom;
    }

    /// <summary>The raw <c>[start, end)</c> of every escaped-break run in <paramref name="text"/> (a run continued from <paramref name="start"/> begins at 0).</summary>
    public static void Runs(ReadOnlySpan<char> text, EscapeState start, List<(int Start, int End)> runs, bool mergeCrCrLf = false)
    {
        ArgumentNullException.ThrowIfNull(runs);
        Core(text, start, default, [], runs, out _, out _, mergeCrCrLf);
    }

    // -- the decoder --

    /// <summary>Where the units go; counts them, and remembers whether the last one was a high surrogate from <c>\u</c> or <c>\U</c>.</summary>
    private ref struct Sink(Span<char> view, Span<int> rawStart, Span<int> rawEnd, bool write)
    {
        private readonly Span<char> _view = view;
        private readonly Span<int> _rawStart = rawStart, _rawEnd = rawEnd;
        public int Count;
        public int HighStart, HighEnd = -1;

        public void Put(char c, int start, int end)
        {
            if (write)
            {
                _view[Count] = c;
                _rawStart[Count] = start;
                _rawEnd[Count] = end;
            }
            Count++;
            HighEnd = -1;
        }

        public readonly void SetLastEnd(int end)
        {
            if (write)
                _rawEnd[Count - 1] = end;
        }

        public void PutHigh(char c, int start, int end)
        {
            Put(c, start, end);
            HighStart = Math.Max(start, 0);
            HighEnd = end;
        }
    }

    private static int Core(ReadOnlySpan<char> text, EscapeState start, Sink sink, Span<int> stateCodes,
        List<(int Start, int End)>? runs, out int incompleteFrom, out bool allText, bool mergeCrCrLf)
    {
        CheckStart(start);
        var n = text.Length;
        var kind = start.Kind;
        var afterCr = start.AfterCr;
        var crGaveLineFeed = start.CrGaveLineFeed; // read only while afterCr: that CR's break gave a unit
        Span<char> esc = stackalloc char[MaxRawPerUnit];
        var escLen = 0;
        var escStart = -1;   // the escape's first raw index; -1 while it began in start.Carried
        var carried = 0;     // how many of esc's characters came from start.Carried
        var runStart = -1;   // the current run's first raw index (0 for a run continued from start)
        var stackedRun = -1; // a run's start while a backslash inside it waits for its next character
        var trailingCrAfterCr = -1; // merged reading: a CR after a CR in a run, at the text's end (review r1, GLM I1)
        var lastCrGaveUnit = false; // the last character was a CR in a run that gave an empty line's LF unit
        if (kind == EscapeStateKind.InEscape)
        {
            start.Carried.AsSpan().CopyTo(esc);
            escLen = carried = start.Carried.Length;
        }
        else if (kind == EscapeStateKind.InRun)
            runStart = 0;

        allText = true;
        var recorded = -1;
        var i = 0;
        while (true)
        {
            if (recorded < i)
            {
                var code = kind switch
                {
                    EscapeStateKind.Text => 0,
                    EscapeStateKind.InRun => !afterCr ? 1 : crGaveLineFeed ? -2 : 2,
                    _ => escStart < 0 ? -1 : 3 + escStart,
                };
                if (!stateCodes.IsEmpty)
                    stateCodes[i] = code;
                allText &= code == 0;
                recorded = i;
            }
            if (i == n)
                break;
            var c = text[i];
            switch (kind)
            {
                case EscapeStateKind.Text:
                    if (c == '\\')
                    {
                        kind = EscapeStateKind.InEscape;
                        esc[0] = c;
                        escLen = 1;
                        escStart = i;
                        carried = 0;
                    }
                    else
                        sink.Put(c, i, i + 1);
                    i++;
                    break;

                case EscapeStateKind.InRun:
                {
                    var previousCrGaveUnit = lastCrGaveUnit;
                    lastCrGaveUnit = false;
                    if ((afterCr && c == '\n') || c is ' ' or '\t')
                    {
                        // The LF of a CR LF, or the indent: dropped. #671: but an empty line whose CR came before the text
                        // ends here, so its unit is given again, as begun before the window: after a prompt's release a
                        // value that begins with it must still be found.
                        if (i == 0 && afterCr && crGaveLineFeed && c == '\n')
                            sink.Put('\n', -1, 1);
                        afterCr = false;
                    }
                    else if (mergeCrCrLf && afterCr && c == '\r' && i + 1 < n && text[i + 1] == '\n')
                    {
                        // The merged reading (review r1, GLM I1; r2, MiMo F1): a child's CR LF behind a PTY prints as
                        // CR CR LF (ONLCR), so a CR straight after a CR, followed by LF, is the same line break. AfterCr
                        // stays set, so the LF is dropped next. Without ONLCR the same text is two breaks (the strict
                        // reading), so a caller decodes both. An empty line's LF unit then maps to the whole merged
                        // break (review r2, MiMo F2).
                        if (previousCrGaveUnit)
                            sink.SetLastEnd(i + 2);
                        else if (i == 0 && crGaveLineFeed)
                            sink.Put('\n', -1, 2); // #671, as above
                    }
                    else if (c == '\r')
                    {
                        // Merged reading: a CR after a CR at the window's end may be the first half of such a CR CR LF:
                        // incomplete (the stream holds it until the next character decides).
                        if (mergeCrCrLf && afterCr && i + 1 == n)
                            trailingCrAfterCr = i;
                        // An empty line: one LF, mapped to its whole break.
                        sink.Put('\n', i, i + 1 < n && text[i + 1] == '\n' ? i + 2 : i + 1);
                        afterCr = crGaveLineFeed = true;
                        lastCrGaveUnit = true;
                    }
                    else if (c is '\n' or Nel)
                    {
                        sink.Put('\n', i, i + 1);
                        afterCr = false;
                    }
                    else if (c is Ls or Ps)
                    {
                        sink.Put(c, i, i + 1);
                        afterCr = false;
                    }
                    else if (c == '\\')
                    {
                        // Perhaps a stacked escaped break, which continues this run; decided by the next character.
                        stackedRun = runStart;
                        kind = EscapeStateKind.InEscape;
                        esc[0] = c;
                        escLen = 1;
                        escStart = i;
                        carried = 0;
                        afterCr = false;
                    }
                    else
                    {
                        runs?.Add((runStart, i));
                        kind = EscapeStateKind.Text;
                        afterCr = false;
                        continue; // the run ends before this character, which is read again as text
                    }
                    i++;
                    break;
                }

                default: // InEscape
                    if (escLen == 1)
                    {
                        if (IsBreak(c))
                        {
                            runStart = stackedRun >= 0 ? stackedRun : Math.Max(escStart, 0);
                            stackedRun = -1;
                            kind = EscapeStateKind.InRun;
                            afterCr = c == '\r';
                            crGaveLineFeed = false;
                            escLen = 0;
                            i++;
                            break;
                        }
                        if (stackedRun >= 0)
                        {
                            runs?.Add((stackedRun, escStart));
                            stackedRun = -1;
                        }
                        if (Simple(c) is { } unit)
                        {
                            sink.Put(unit, escStart, i + 1);
                            kind = EscapeStateKind.Text;
                            escLen = 0;
                            i++;
                        }
                        else if (c is 'x' or 'u' or 'U')
                        {
                            esc[escLen++] = c;
                            i++;
                        }
                        else
                        {
                            PutLiteral(ref sink, esc[..escLen], escStart, carried);
                            kind = EscapeStateKind.Text;
                            escLen = 0; // c is read again as text
                        }
                        break;
                    }
                    var braced = escLen > 2 && esc[2] == '{';
                    var continues = braced
                        ? (c == '}' ? escLen > 3 : IsHex(c) && escLen < 3 + MaxBracedDigits)
                        : IsHex(c) || (c == '{' && escLen == 2 && esc[1] == 'u');
                    if (!continues)
                    {
                        PutLiteral(ref sink, esc[..escLen], escStart, carried);
                        kind = EscapeStateKind.Text;
                        escLen = 0; // c is read again as text
                        break;
                    }
                    esc[escLen++] = c;
                    i++;
                    if (braced ? c != '}' : escLen < 2 + HexDigits(esc[1]))
                        break;
                    var value = 0;
                    foreach (var digit in braced ? esc[3..(escLen - 1)] : esc[2..escLen])
                        value = value * 16 + HexValue(digit);
                    if (value > 0x10FFFF)
                        PutLiteral(ref sink, esc[..escLen], escStart, carried);
                    else if (value >= 0x10000)
                    {
                        sink.Put((char)(0xD800 + ((value - 0x10000) >> 10)), escStart, i);
                        sink.Put((char)(0xDC00 + ((value - 0x10000) & 0x3FF)), escStart, i);
                    }
                    else if (esc[1] != 'x' && char.IsHighSurrogate((char)value))
                        sink.PutHigh((char)value, escStart, i);
                    else
                        sink.Put((char)value, escStart, i);
                    kind = EscapeStateKind.Text;
                    escLen = 0;
                    break;
            }
        }

        incompleteFrom = n;
        if (kind == EscapeStateKind.InRun)
        {
            runs?.Add((runStart, n));
            if (trailingCrAfterCr >= 0)
                incompleteFrom = trailingCrAfterCr;
        }
        else if (kind == EscapeStateKind.InEscape)
        {
            if (stackedRun >= 0)
                runs?.Add((stackedRun, escStart));
            // Still incomplete: its characters stay literal in this view; a stream holds them (D4).
            PutLiteral(ref sink, esc[..escLen], escStart, carried);
            incompleteFrom = Math.Max(escStart, 0);
        }
        else if (sink.HighEnd == n)
            incompleteFrom = sink.HighStart; // a high surrogate's escape at the end: its low half may follow
        return sink.Count;
    }

    /// <summary>An escape's characters as themselves: a carried one with raw span (-1, 0), the others their own.</summary>
    private static void PutLiteral(ref Sink sink, scoped ReadOnlySpan<char> esc, int escStart, int carried)
    {
        for (var j = 0; j < esc.Length; j++)
        {
            if (j < carried)
                sink.Put(esc[j], -1, 0);
            else
            {
                var at = escStart < 0 ? j - carried : escStart + j;
                sink.Put(esc[j], at, at + 1);
            }
        }
    }

    private static char? Simple(char c) => c switch
    {
        '0' => '\0',
        'a' => '\a',
        'b' => '\b',
        't' or '\t' => '\t',
        'n' => '\n',
        'v' => '\v',
        'f' => '\f',
        'r' => '\r',
        'e' => '\u001B',
        ' ' => ' ',
        '"' => '"',
        '\'' => '\'',
        '/' => '/',
        '\\' => '\\',
        'N' => Nel,
        '_' => (char)0xA0,
        'L' => Ls,
        'P' => Ps,
        _ => null,
    };

    private static bool IsBreak(char c) => c is '\n' or '\r' or Nel or Ls or Ps;

    private static bool StartsEscape(char c) => Simple(c) is not null || IsBreak(c) || c is 'x' or 'u' or 'U';

    private static bool IsHex(char c) => char.IsAsciiHexDigit(c);

    private static int HexValue(char c) => c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;

    private static int HexDigits(char type) => type switch { 'x' => 2, 'u' => 4, _ => 8 };

    private static void CheckStart(EscapeState start)
    {
        ArgumentNullException.ThrowIfNull(start.Carried, nameof(start));
        if (start.Kind != EscapeStateKind.InEscape)
        {
            if (start.Carried.Length > 0)
                throw new ArgumentException("Only an InEscape state carries characters.", nameof(start));
            if (start.CrGaveLineFeed && !(start.Kind == EscapeStateKind.InRun && start.AfterCr))
                throw new ArgumentException("CrGaveLineFeed goes with InRun and AfterCr.", nameof(start));
            return;
        }
        var carried = start.Carried;
        var valid = carried.Length is >= 1 and <= MaxCarried && carried[0] == '\\'
            && (carried.Length == 1 || (carried[1] is 'x' or 'u' or 'U' && carried.Length < 2 + HexDigits(carried[1])
                && carried.AsSpan(2).ContainsAnyExcept(HexDigitValues) is false)
                || (carried.StartsWith(@"\u{", StringComparison.Ordinal) && carried.AsSpan(3).ContainsAnyExcept(HexDigitValues) is false));
        if (!valid)
            throw new ArgumentException("An InEscape state carries the start of an escape: a backslash, then x, u or U and fewer hex digits than it needs, or u, an opening brace and up to 6.", nameof(start));
    }

    private static readonly System.Buffers.SearchValues<char> HexDigitValues =
        System.Buffers.SearchValues.Create("0123456789ABCDEFabcdef");

    private static void CheckCapacity(ReadOnlySpan<char> text, EscapeState start, Span<char> view, Span<int> rawStart, Span<int> rawEnd)
    {
        var need = (start.Carried?.Length ?? 0) + text.Length;
        if (view.Length < need || rawStart.Length < need || rawEnd.Length < need)
            throw new ArgumentException("view, rawStart and rawEnd must each hold start.Carried.Length + text.Length entries.", nameof(view));
    }
}
