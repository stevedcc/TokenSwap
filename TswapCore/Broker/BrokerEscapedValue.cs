using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace TswapCore.Broker;

/// <summary>
/// #537: finds a served value in the output however JSON's or YAML's double-quoted escapes spell it (<c>\u0041</c>,
/// <c>\x41</c>, <c>\U00000041</c>, surrogate pairs, <c>\n</c>, YAML's escaped line breaks), in any mix with literal
/// UTF-8, decoded once; what <see cref="Fingerprints.EscapeView"/> does for <c>run</c>, on bytes and without a copy.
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

    /// <summary>Bytes of escaped line breaks and their indentation held back at most, over the longest spelling without them.</summary>
    internal const int MaxFoldBytes = 4096;

    private readonly char[][] _spellings;
    private readonly int _units; // the most units a match reads
    private readonly bool[] _firstByte = new bool[256]; // the bytes a match can start with

    /// <param name="spellings">The value and its other Unicode spellings; this owns and zeroes them (<see cref="Clear"/>).</param>
    public BrokerEscapedValue(IEnumerable<char[]> spellings)
    {
        _spellings = [.. spellings.Where(static s => s.Length > 0)];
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
            Span<byte> first = stackalloc byte[4];
            if (Rune.DecodeFromUtf16(s, out var rune, out _) == OperationStatus.Done)
                _firstByte[first[..rune.EncodeToUtf8(first)][0]] = true;
        }
    }

    /// <summary>The most bytes held back (<see cref="HoldFrom"/>).</summary>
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
        if (BreakAt(value, 0) == 0 && data[at] == '\\' && at + 1 < data.Length && (data[at + 1] is (byte)'\r' or (byte)'\n'))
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
    /// The first index of <paramref name="data"/>, at or after <paramref name="from"/>, where a match could start that
    /// the data doesn't hold whole; its length when there is none. Only escapes are looked at: a spelling without any is
    /// one of the redactor's forms, which its window holds. Nothing more than <see cref="MaxHeld"/> bytes from the end is held.
    /// </summary>
    public int HoldFrom(ReadOnlySpan<byte> data, int from)
    {
        if (_units == 0)
            return data.Length;
        var lastEscape = data.LastIndexOf((byte)'\\');
        // Without an escaped line break a match is at most the longest escape for every character.
        var tail = data[Math.Max(0, data.Length - MaxHeld)..];
        var held = tail.IndexOf("\\\n"u8) >= 0 || tail.IndexOf("\\\r"u8) >= 0 ? MaxHeld : _units * MaxEscape;
        for (var i = Math.Max(from, data.Length - held); i <= lastEscape; i++)
        {
            var reader = new Reader(data, i);
            for (var n = 0; n < _units; n++)
                if (!reader.Next(out _, out _))
                    return i;
        }
        return data.Length;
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

    /// <summary>Reads the data one decoded character at a time.</summary>
    private ref struct Reader(ReadOnlySpan<byte> data, int at)
    {
        private readonly ReadOnlySpan<byte> _data = data;
        private bool _inBreak; // after an escaped line break: indentation is dropped, each further break is an empty line

        /// <summary>The first byte not read.</summary>
        public int Position { get; private set; } = at;

        /// <summary>
        /// The next character (<paramref name="low"/>: its low surrogate when one spelling gives both, else 0). False when
        /// the data ends before it is whole. A backslash that starts no escape is itself; so is a byte that isn't UTF-8.
        /// </summary>
        public bool Next(out char unit, out char low)
        {
            (unit, low) = ('\0', '\0');
            while (Position < _data.Length)
            {
                var c = _data[Position];
                if (_inBreak && (c is (byte)' ' or (byte)'\t'))
                {
                    Position++;
                    continue;
                }
                if (_inBreak && (c is (byte)'\r' or (byte)'\n'))
                {
                    unit = '\n';
                    SkipBreak();
                    return true;
                }
                if (c != '\\')
                {
                    _inBreak = false;
                    return Literal(out unit, out low);
                }
                if (Position + 1 == _data.Length)
                    return false;
                if (_data[Position + 1] is (byte)'\r' or (byte)'\n')
                {
                    Position++;
                    SkipBreak();
                    _inBreak = true;
                    continue;
                }
                _inBreak = false;
                return Escape(out unit, out low);
            }
            return false;
        }

        private void SkipBreak() =>
            Position += _data[Position] == '\r' && Position + 1 < _data.Length && _data[Position + 1] == '\n' ? 2 : 1;

        private bool Literal(out char unit, out char low)
        {
            (unit, low) = ('\0', '\0');
            var status = Rune.DecodeFromUtf8(_data[Position..], out var rune, out var read);
            if (status is OperationStatus.NeedMoreData)
                return false;
            Position += read;
            Split(status is OperationStatus.Done ? rune.Value : 0xFFFD, out unit, out low);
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

        private static void Split(int codePoint, out char unit, out char low)
        {
            unit = codePoint < 0x10000 ? (char)codePoint : (char)(0xD800 + ((codePoint - 0x10000) >> 10));
            low = codePoint < 0x10000 ? '\0' : (char)(0xDC00 + ((codePoint - 0x10000) & 0x3FF));
        }

        /// <summary>The one-letter escapes of JSON and YAML, as <see cref="Fingerprints.EscapeView"/> reads them.</summary>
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
