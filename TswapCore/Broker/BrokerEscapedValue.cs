using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace TswapCore.Broker;

/// <summary>
/// #537: finds a served value in the output however JSON's or YAML's double-quoted escapes spell it (<c>\u0041</c>,
/// <c>\x41</c>, <c>\U00000041</c>, surrogate pairs, <c>\n</c>, YAML's escaped line breaks), in any mix with literal
/// UTF-8, and <c>\'</c> and <c>\u{41}</c> of programming languages' own strings (#553), decoded once; what <see cref="Fingerprints.EscapeView"/> does for <c>run</c>, on bytes and without a copy.
/// A fixed list of forms can't hold these: every character has several spellings. A line break of the value matches any
/// line break, literal or escaped, as in <see cref="BrokerRedactor.MatchLength"/>.
/// <para>
/// How much must be held back between chunks (<see cref="HoldFrom"/>) depends on the output and the value's length only,
/// never on whether the output so far matches the value: a delay that did would confirm prefixes of the value.
/// </para>
/// </summary>
internal sealed class BrokerEscapedValue
{
    /// <summary>The longest escape: <c>\UXXXXXXXX</c>.</summary>
    private const int MaxEscape = 10;

    /// <summary>More than <see cref="MaxEscape"/>, so an index and every index one step after it have places of their own.</summary>
    private const int Ring = 16;

    /// <summary>Bytes of escaped line breaks and their indentation held back at most, over the longest spelling without them.</summary>
    internal const int MaxFoldBytes = 4096;

    private readonly char[][] _spellings;
    private readonly int _units; // the most units a match reads
    private readonly bool[] _firstByte = new bool[256]; // the bytes a match can start with

    /// <param name="spellings">The value and its other Unicode spellings; this owns and zeroes them (<see cref="Clear"/>).</param>
    public BrokerEscapedValue(IEnumerable<char[]> spellings)
    {
        _spellings = [.. spellings.Where(static s => s.Length > 0)];
        Span<byte> first = stackalloc byte[4];
        foreach (var s in _spellings)
        {
            var units = s.Length;
            for (var i = 0; i < s.Length; i += Math.Max(BreakAt(s, i), 1))
                if (BreakAt(s, i) == 1)
                    units++; // any break may be written as CR LF
            _units = Math.Max(_units, units);
            _firstByte['\\'] = true;
            if (BreakAt(s, 0) > 0)
                _firstByte['\r'] = _firstByte['\n'] = true;
            if (Rune.DecodeFromUtf16(s, out var rune, out _) == OperationStatus.Done)
                _firstByte[first[..rune.EncodeToUtf8(first)][0]] = true;
        }
    }

    /// <summary>The most bytes held back (<see cref="HoldFrom"/>); output that needs more is stopped.</summary>
    internal int MaxHeld => _units == 0 ? 0 : _units * MaxEscape + MaxFoldBytes;

    /// <summary>The bytes of the longest match of the value at <paramref name="at"/>, or 0; one that runs past the end is none.</summary>
    public int MatchLength(ReadOnlySpan<byte> data, int at)
    {
        var longest = 0;
        if (!_firstByte[data[at]])
            return 0;
        foreach (var spelling in _spellings)
            longest = Math.Max(longest, MatchLength(spelling, data, at));
        return longest;
    }

    private static int MatchLength(ReadOnlySpan<char> value, ReadOnlySpan<byte> data, int at)
    {
        if (BreakAt(value, 0) == 0 && data[at] == '\\' && BreakAt(data, at + 1, out _) > 0)
            return 0; // the value starts after the escaped line break, not at it
        var reader = new Reader(data, at);
        for (var f = 0; f < value.Length;)
        {
            if (!reader.Next(out var unit, out var low))
                return 0;
            if (BreakAt(value, f) is var b and > 0)
            {
                if (unit is not ('\r' or '\n'))
                    return 0;
                f += b;
                var after = reader;
                if (unit == '\r' && after.Next(out var next, out _) && next == '\n')
                    reader = after;
                continue;
            }
            if (unit != value[f++])
                return 0;
            if (low != 0 && (f == value.Length || low != value[f++]))
                return 0;
        }
        return reader.Position - at;
    }

    /// <summary>
    /// The first index of <paramref name="data"/> where a match could start that the data doesn't hold whole, or its length
    /// when there is none: where fewer characters than the value has can be read before the end. Only escapes are looked
    /// at: a spelling without any is one of the redactor's forms, which its window holds. When more than
    /// <see cref="MaxHeld"/> bytes would be held, the output can't be redacted and the caller must stop it.
    /// </summary>
    public int HoldFrom(ReadOnlySpan<byte> data)
    {
        var lastEscape = _units == 0 ? -1 : data.LastIndexOf((byte)'\\');
        if (lastEscape < 0)
            return data.Length;
        // From the end back: how many characters can be read from each index, plainly and inside an escaped line break,
        // is one step more than from the index that step leads to. No step is longer than an escape, so once that many
        // indexes in a row have enough, every earlier one has.
        Span<int> plain = stackalloc int[Ring], inBreak = stackalloc int[Ring];
        plain.Clear();
        inBreak.Clear();
        var hold = data.Length;
        var enough = 0;
        for (var i = data.Length - 1; i >= 0 && enough < MaxEscape; i--)
        {
            int Count(bool startInBreak, ReadOnlySpan<byte> data, ReadOnlySpan<int> plain, ReadOnlySpan<int> inBreak)
            {
                var reader = new Reader(data, i, startInBreak);
                var step = reader.Step(out _, out _);
                if (step == ReadStep.Incomplete)
                    return 0;
                var rest = reader.Position == data.Length ? 0 : (reader.InBreak ? inBreak : plain)[reader.Position % Ring];
                return Math.Min(_units, rest + (step == ReadStep.Character ? 1 : 0));
            }
            var (a, b) = (Count(false, data, plain, inBreak), Count(true, data, plain, inBreak));
            (plain[i % Ring], inBreak[i % Ring]) = (a, b);
            enough = a == _units && b == _units ? enough + 1 : 0;
            if (a < _units && i <= lastEscape)
                hold = i;
        }
        return hold;
    }

    /// <summary>For tests: how many characters can be read from <paramref name="at"/> before the data ends.</summary>
    internal static int CharactersFrom(ReadOnlySpan<byte> data, int at)
    {
        var reader = new Reader(data, at);
        var n = 0;
        while (reader.Next(out _, out _))
            n++;
        return n;
    }

    public void Clear()
    {
        foreach (var s in _spellings)
            CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(s.AsSpan()));
    }

    private static int BreakAt(ReadOnlySpan<char> text, int at) => text[at] switch
    {
        '\r' => at + 1 < text.Length && text[at + 1] == '\n' ? 2 : 1,
        '\n' => 1,
        _ => 0,
    };

    /// <summary>
    /// The bytes of the line break at <paramref name="at"/>, or 0; -1 when the data ends inside what may be one. The
    /// breaks are <see cref="Fingerprints.EscapeView"/>'s: CR LF, CR, LF, and as PyYAML and libyaml read them NEL, LS
    /// and PS. <paramref name="unit"/>: what an empty line ending in it gives.
    /// </summary>
    private static int BreakAt(ReadOnlySpan<byte> data, int at, out char unit)
    {
        unit = '\n';
        var rest = data[Math.Min(at, data.Length)..];
        if (rest.IsEmpty)
            return -1;
        switch (rest[0])
        {
            case (byte)'\r':
                return rest.Length > 1 && rest[1] == '\n' ? 2 : 1;
            case (byte)'\n':
                return 1;
            case 0xC2:
                return rest.Length == 1 ? -1 : rest[1] == 0x85 ? 2 : 0;
            case 0xE2:
                if (rest.Length > 1 && rest[1] != 0x80)
                    return 0;
                if (rest.Length < 3)
                    return -1;
                unit = (char)(0x2000 + (rest[2] & 0x3F));
                return rest[2] is 0xA8 or 0xA9 ? 3 : 0;
            default:
                return 0;
        }
    }

    private enum ReadStep { Character, Skipped, Incomplete }

    /// <summary>Reads the data one decoded character at a time.</summary>
    private ref struct Reader(ReadOnlySpan<byte> data, int at, bool inBreak = false)
    {
        private readonly ReadOnlySpan<byte> _data = data;

        /// <summary>The first byte not read.</summary>
        public int Position { get; private set; } = at;

        /// <summary>After an escaped line break: indentation is dropped, and each further line break is an empty line.</summary>
        public bool InBreak { get; private set; } = inBreak;

        /// <summary>The next character, or false when the data ends before it is whole (<see cref="Step"/>).</summary>
        public bool Next(out char unit, out char low)
        {
            while (true)
            {
                var step = Step(out unit, out low);
                if (step != ReadStep.Skipped)
                    return step == ReadStep.Character;
            }
        }

        /// <summary>
        /// One step of at most <see cref="MaxEscape"/> bytes: a character (<paramref name="low"/>: its low surrogate when
        /// one spelling gives both, else 0), or bytes that spell none. A backslash that starts no escape is itself; a byte
        /// that isn't UTF-8 is a character no value has (a high surrogate followed by none).
        /// </summary>
        public ReadStep Step(out char unit, out char low)
        {
            (unit, low) = ('\0', '\0');
            if (Position >= _data.Length)
                return ReadStep.Incomplete;
            var c = _data[Position];
            if (InBreak && (c is (byte)' ' or (byte)'\t'))
            {
                Position++;
                return ReadStep.Skipped;
            }
            if (InBreak && BreakAt(_data, Position, out var emptyLine) is var empty and not 0)
            {
                if (empty < 0)
                    return ReadStep.Incomplete;
                unit = emptyLine;
                Position += empty;
                return ReadStep.Character;
            }
            if (c != '\\')
            {
                InBreak = false;
                return Literal(out unit, out low) ? ReadStep.Character : ReadStep.Incomplete;
            }
            var folded = BreakAt(_data, Position + 1, out _);
            if (folded < 0)
                return ReadStep.Incomplete;
            if (folded > 0)
            {
                Position += 1 + folded;
                InBreak = true;
                return ReadStep.Skipped;
            }
            InBreak = false;
            return Escape(out unit, out low) ? ReadStep.Character : ReadStep.Incomplete;
        }

        private bool Literal(out char unit, out char low)
        {
            (unit, low) = ('\0', '\0');
            var status = Rune.DecodeFromUtf8(_data[Position..], out var rune, out var read);
            if (status is OperationStatus.NeedMoreData)
                return false;
            Position += read;
            if (status is OperationStatus.Done)
                Split(rune.Value, out unit, out low);
            else
                unit = (char)0xD800;
            return true;
        }

        private bool Escape(out char unit, out char low)
        {
            (unit, low) = ('\\', '\0');
            var kind = _data[Position + 1];
            if (Simple(kind) is { } simple)
            {
                unit = simple;
                Position += 2;
                return true;
            }
            if (kind == 'u' && Position + 2 < _data.Length && _data[Position + 2] == '{')
                return Braced(out unit, out low);
            var digits = kind switch { (byte)'x' => 2, (byte)'u' => 4, (byte)'U' => 8, _ => 0 };
            var value = 0u;
            for (var i = 0; i < digits; i++)
            {
                if (Position + 2 + i == _data.Length)
                    return false;
                var digit = _data[Position + 2 + i];
                if (!char.IsAsciiHexDigit((char)digit))
                {
                    digits = 0;
                    break;
                }
                value = value * 16 + (uint)(digit <= '9' ? digit - '0' : (digit | 0x20) - 'a' + 10);
            }
            if (digits == 0 || value > 0x10FFFF)
            {
                Position++; // not an escape: the backslash is itself
                return true;
            }
            Position += 2 + digits;
            Split((int)value, out unit, out low);
            return true;
        }

        /// <summary><c>\u{X}</c> with 1 to 6 hex digits; anything else is a backslash and what follows it.</summary>
        private bool Braced(out char unit, out char low)
        {
            (unit, low) = ('\\', '\0');
            var value = 0;
            for (var n = 0; ; n++)
            {
                var at = Position + 3 + n;
                if (at == _data.Length)
                    return false;
                var c = (char)_data[at];
                if (c == '}' && n > 0 && value <= 0x10FFFF)
                {
                    Position = at + 1;
                    Split(value, out unit, out low);
                    return true;
                }
                if (n == 6 || !char.IsAsciiHexDigit(c))
                {
                    Position++;
                    return true;
                }
                value = value * 16 + (c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
            }
        }

        private static void Split(int codePoint, out char unit, out char low)
        {
            unit = codePoint < 0x10000 ? (char)codePoint : (char)(0xD800 + ((codePoint - 0x10000) >> 10));
            low = codePoint < 0x10000 ? '\0' : (char)(0xDC00 + ((codePoint - 0x10000) & 0x3FF));
        }

        /// <summary>The one-letter escapes, as <see cref="Fingerprints.EscapeView"/> reads them.</summary>
        private static char? Simple(byte c) => (char)c switch
        {
            '0' => '\0',
            'a' => '\a',
            'b' => '\b',
            't' or '\t' => '\t',
            'n' => '\n',
            'v' => '\v',
            'f' => '\f',
            'r' => '\r',
            'e' => (char)0x1B,
            ' ' => ' ',
            '"' => '"',
            '\'' => '\'',
            '/' => '/',
            '\\' => '\\',
            'N' => (char)0x85,
            '_' => (char)0xA0,
            'L' => (char)0x2028,
            'P' => (char)0x2029,
            _ => null,
        };
    }
}
