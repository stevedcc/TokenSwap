using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace TswapCore.Broker;

/// <summary>
/// The streaming redactor (brief T8 decision 8). Every response body passes through it before it
/// reaches the client, and every response header value is checked with <see cref="Contains"/>.
/// <para>
/// <b>Best effort:</b> a hostile upstream can obfuscate a value past any window. The guarantee is
/// that the broker never emits a <i>known form</i> of the value (<see cref="Forms"/>), and only ever
/// sends the value to that route's upstream, over TLS, inside the route's path and method envelope.
/// </para>
/// <para>
/// It holds a sliding window of (longest form − 1) bytes between chunks, flushed at the end; it
/// never buffers the body. Matches are leftmost, longest form first, and replaced by
/// <c>[REDACTED]</c>.
/// </para>
/// <para>
/// Brief T63 (#417): each break in a form (<c>\r\n</c>, <c>\n</c> or a lone <c>\r</c>) matches any break in the
/// output, in any mix, at least as broadly as <c>redact</c> and <c>run</c> match line endings
/// (<see cref="MatchLength"/>). Every form's spelling with each break as <c>\r\n</c> is listed too, so the longest form
/// is the longest possible match and the window stays the longest form's length minus one.
/// </para>
/// <para>
/// #537: the value is also found however JSON or YAML escapes spell it (<see cref="BrokerEscapedValue"/>). Output with
/// escapes near its end may be held back further than the window, by the escapes and never by what they spell.
/// </para>
/// </summary>
public sealed class BrokerRedactor
{
    public static readonly byte[] Replacement = "[REDACTED]"u8.ToArray();

    /// <summary>A derived base64 core shorter than this is not used (it would redact ordinary text).</summary>
    private const int MinAlignedCoreLength = 8;

    private readonly byte[][] _forms;       // longest first
    private readonly bool[] _firstByte = new bool[256];
    private byte[] _carry = [];
    private bool _stopped;

    private BrokerRedactor(byte[][] forms, BrokerEscapedValue escaped)
    {
        _forms = forms;
        Escaped = escaped;
        foreach (var f in forms)
            MarkFirstBytes(f, _firstByte);
        Window = forms.Length == 0 ? 0 : forms[0].Length - 1;
    }

    /// <summary>The byte patterns redacted, longest first.</summary>
    public IReadOnlyList<byte[]> Forms => _forms;

    /// <summary>#537: the value in any JSON or YAML escaping.</summary>
    internal BrokerEscapedValue Escaped { get; }

    /// <summary>The bytes held back between chunks, where no escapes are near: the longest form's length minus one.</summary>
    public int Window { get; }

    /// <summary>
    /// The forms of <paramref name="secret"/> (decision 8): the raw value; base64 with and without
    /// padding, and base64url (also at the two other byte alignments, as found inside a longer
    /// base64 stream); for a <c>basic</c> route (<paramref name="basicUser"/>) the exact
    /// <c>base64(user:secret)</c> the broker sent and <c>user:secret</c>; hex, upper and lower case;
    /// percent-encoded (upper and lower hex, and form encoding); JSON-escaped (default, relaxed and
    /// minimal escaping, each also with <c>\/</c>); the value's base64 wrapped at 76 (LF and CRLF)
    /// and 64 columns, hex with spaces between bytes, and hex wrapped at 60 (T9 fix round 1).
    /// <c>tswap run</c>'s redaction covers the raw value, which is included. Brief T54: every one of these
    /// forms of the value's NFC and NFD spellings too (<see cref="FormsOf"/>), when its bytes are UTF-8.
    /// </summary>
    public static BrokerRedactor ForSecret(ReadOnlySpan<byte> secret, string? basicUser)
    {
        var forms = FormsOf(secret, basicUser);

        // Brief T54: the same list for the NFC and the NFD spelling of the value, when its bytes are valid
        // UTF-8 (strict decode) and that spelling's UTF-8 differs from them. Bytes that are not UTF-8 get
        // today's forms only.
        string text;
        try
        {
            text = StrictUtf8.GetString(secret);
        }
        catch (DecoderFallbackException)
        {
            return new BrokerRedactor([.. forms.OrderByDescending(f => f.Length)], new BrokerEscapedValue([]));
        }
        List<char[]> spellings = [text.ToCharArray()];
        foreach (var normalised in new[] { text.Normalize(NormalizationForm.FormC), text.Normalize(NormalizationForm.FormD) })
        {
            var bytes = Encoding.UTF8.GetBytes(normalised);
            try
            {
                if (bytes.AsSpan().SequenceEqual(secret))
                    continue;
                spellings.Add(normalised.ToCharArray());
                foreach (var form in FormsOf(bytes, basicUser))
                {
                    if (!forms.Any(f => f.AsSpan().SequenceEqual(form)))
                        forms.Add(form);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        return new BrokerRedactor([.. forms.OrderByDescending(f => f.Length)], new BrokerEscapedValue(spellings));
    }

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// The forms <see cref="ForSecret"/> lists for one spelling of the value, in the order they are first
    /// produced (no duplicates; not yet sorted longest first).
    /// Brief T63 (#417): each break in a form (<c>\r\n</c>, <c>\n</c> or a lone <c>\r</c>) matches any break in the
    /// output, in any mix, at least as broadly as <c>redact</c> and <c>run</c> match line endings. The list ends with the
    /// CRLF spelling (every break written <c>\r\n</c>) of every form holding a one-byte break: never needed to match,
    /// it makes the longest form the longest possible match (<see cref="MaxMatchLength"/>), so the window holds every match.
    /// </summary>
    internal static List<byte[]> FormsOf(ReadOnlySpan<byte> secret, string? basicUser)
    {
        List<byte[]> forms = [];
        void Add(byte[] form)
        {
            if (form.Length > 0 && !forms.Any(f => f.AsSpan().SequenceEqual(form)))
                forms.Add(form);
        }
        void AddText(string text) => Add(Encoding.UTF8.GetBytes(text));
        void AddWrapped(string text, int width, string eol)
        {
            if (text.Length > width)
                AddText(string.Join(eol, text.Chunk(width).Select(c => new string(c))));
        }
        void AddBase64(byte[] bytes)
        {
            var b64 = Convert.ToBase64String(bytes);
            var url = b64.Replace('+', '-').Replace('/', '_');
            AddText(b64);
            AddText(b64.TrimEnd('='));
            AddText(url);
            AddText(url.TrimEnd('='));
        }

        var raw = secret.ToArray();
        Add(raw);
        AddBase64(raw);

        // The value inside a longer base64 stream: at each byte alignment k, the characters that
        // depend only on the value's bytes.
        for (var k = 0; k < 3; k++)
        {
            var padded = new byte[k + raw.Length];
            try
            {
                raw.CopyTo(padded, k);
                var encoded = Convert.ToBase64String(padded);
                var start = (8 * k + 5) / 6;
                var end = 8 * (k + raw.Length) / 6;
                if (end - start < MinAlignedCoreLength)
                    continue;
                var core = encoded[start..end];
                AddText(core);
                AddText(core.Replace('+', '-').Replace('/', '_'));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(padded); // T13: every iteration, the continue path too
            }
        }

        if (basicUser is not null)
        {
            var composite = Encoding.ASCII.GetBytes(basicUser + ":").Concat(raw).ToArray();
            Add(composite);
            AddBase64(composite);
        }

        var hex = Convert.ToHexString(raw);
        AddText(hex);
        AddText(hex.ToLowerInvariant());

        // T9 fix round 1 (MiMo I3): the shapes common tools print the value alone in. Base64
        // wrapped at 76 columns (GNU base64, MIME with CRLF) and at 64 (openssl base64); hex with a
        // space between bytes (od -An -tx1, xxd -g1, within one line) and plain hex wrapped at 60
        // (xxd -p). A value inside a longer wrapped stream, or split over xxd's or od's lines
        // with offsets and an ASCII column between, is not covered (docs/broker-threat-model.md says so).
        var b64Plain = Convert.ToBase64String(raw);
        AddWrapped(b64Plain, 76, "\n");
        AddWrapped(b64Plain, 76, "\r\n");
        AddWrapped(b64Plain, 64, "\n");
        var lowerHex = hex.ToLowerInvariant();
        if (raw.Length > 1)
        {
            AddText(string.Join(' ', Enumerable.Range(0, raw.Length).Select(i => lowerHex.Substring(2 * i, 2))));
            AddText(string.Join(' ', Enumerable.Range(0, raw.Length).Select(i => hex.Substring(2 * i, 2))));
        }
        AddWrapped(lowerHex, 60, "\n");

        var value = Encoding.UTF8.GetString(raw);
        var percent = Uri.EscapeDataString(value);
        AddText(percent);
        AddText(LowerHexEscapes(percent));
        var form = WebUtility.UrlEncode(value);
        AddText(form);
        AddText(LowerHexEscapes(form));

        foreach (var json in new[]
                 {
                     JsonEncodedText.Encode(value).Value,
                     JsonEncodedText.Encode(value, JavaScriptEncoder.UnsafeRelaxedJsonEscaping).Value,
                     MinimalJsonEscape(value),
                 })
        {
            AddText(json);
            AddText(json.Replace("/", "\\/"));
        }

        // Brief T63 (#417): the CRLF spelling of every form with a one-byte break, so no match is longer than the
        // longest form.
        foreach (var f in forms.ToArray())
        {
            if (MaxMatchLength(f) != f.Length)
                Add(CrLfSpelling(f));
        }

        return forms;
    }

    /// <summary>Brief T63: the length of the line break at <paramref name="at"/> (2 for <c>\r\n</c>, 1 for a lone <c>\r</c> or a <c>\n</c>), or 0.</summary>
    private static int BreakAt(ReadOnlySpan<byte> bytes, int at) => bytes[at] switch
    {
        (byte)'\r' => at + 1 < bytes.Length && bytes[at + 1] == (byte)'\n' ? 2 : 1,
        (byte)'\n' => 1,
        _ => 0,
    };

    /// <summary>Brief T63: <paramref name="form"/> with every line break written <c>\r\n</c>.</summary>
    private static byte[] CrLfSpelling(ReadOnlySpan<byte> form)
    {
        var spelled = new byte[MaxMatchLength(form)];
        var n = 0;
        for (var i = 0; i < form.Length;)
        {
            if (BreakAt(form, i) is var b and > 0)
            {
                spelled[n++] = (byte)'\r';
                spelled[n++] = (byte)'\n';
                i += b;
            }
            else
            {
                spelled[n++] = form[i++];
            }
        }
        return spelled;
    }

    /// <summary>
    /// Brief T63 (#417): the data bytes <paramref name="form"/> matches at <paramref name="at"/>, or 0 when it doesn't
    /// match there or runs past the end of <paramref name="data"/>. A line break of the form (<c>\r\n</c>, a lone
    /// <c>\r</c>, or a <c>\n</c>) matches any line break of the data, consuming two or one bytes on each side as found
    /// (a data <c>\r\n</c> is taken whole when both bytes are there; a <c>\r</c> at the data's end is a lone
    /// <c>\r</c>); every other byte matches only itself.
    /// </summary>
    internal static int MatchLength(ReadOnlySpan<byte> form, ReadOnlySpan<byte> data, int at)
    {
        var d = at;
        for (var f = 0; f < form.Length;)
        {
            if (d >= data.Length)
                return 0;
            if (BreakAt(form, f) is var fb and > 0)
            {
                if (BreakAt(data, d) is not (var db and > 0))
                    return 0;
                f += fb;
                d += db;
            }
            else
            {
                if (data[d] != form[f])
                    return 0;
                f++;
                d++;
            }
        }
        return d - at;
    }

    /// <summary>Brief T63 (#417): the most data bytes <paramref name="form"/> can match: its length plus one per one-byte break.</summary>
    internal static int MaxMatchLength(ReadOnlySpan<byte> form)
    {
        var length = form.Length;
        for (var i = 0; i < form.Length;)
        {
            var b = BreakAt(form, i);
            if (b == 1)
                length++;
            i += Math.Max(b, 1);
        }
        return length;
    }

    /// <summary>Brief T63 (#417): marks the bytes a match of <paramref name="form"/> can start with (both <c>\r</c> and <c>\n</c> for a form starting with a break).</summary>
    internal static void MarkFirstBytes(ReadOnlySpan<byte> form, bool[] table)
    {
        if (BreakAt(form, 0) > 0)
        {
            table['\r'] = true;
            table['\n'] = true;
        }
        else
        {
            table[form[0]] = true;
        }
    }

    private static string LowerHexEscapes(string s) =>
        Regex.Replace(s, "%[0-9A-F]{2}", m => m.Value.ToLowerInvariant(), RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private static string MinimalJsonEscape(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var c in s)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case < ' ': sb.Append("\\u").Append(((int)c).ToString("x4", System.Globalization.CultureInfo.InvariantCulture)); break;
                default: sb.Append(c); break;
            }
        }
        return sb.ToString();
    }

    /// <summary>True when <paramref name="headerValue"/> (as its Latin-1 wire bytes) contains a form.</summary>
    public bool Contains(string headerValue)
    {
        var bytes = Encoding.Latin1.GetBytes(headerValue);
        var utf8 = Encoding.UTF8.GetBytes(headerValue);
        return IndexOfForm(bytes) >= 0 || IndexOfForm(utf8) >= 0;
    }

    private int IndexOfForm(ReadOnlySpan<byte> data)
    {
        for (var i = 0; i < data.Length; i++)
            if (MatchAt(data, i) > 0)
                return i;
        return -1;
    }

    /// <summary>
    /// The data bytes the first form (longest first) that matches at <paramref name="i"/> within <paramref name="data"/>
    /// covers, or 0; brief T63: any line break matches any line break (<see cref="MatchLength"/>). #537: or the value in
    /// JSON or YAML escapes there, when that is longer.
    /// </summary>
    private int MatchAt(ReadOnlySpan<byte> data, int i)
    {
        var escaped = Escaped.MatchLength(data, i);
        if (_firstByte[data[i]])
            foreach (var form in _forms)
                if (MatchLength(form, data, i) is var length and > 0)
                    return Math.Max(length, escaped);
        return escaped;
    }

    /// <summary>Redacts <paramref name="input"/> into <paramref name="output"/>, holding back <see cref="Window"/> bytes, or more where escapes are near the end (#537).</summary>
    /// <exception cref="BrokerRedactionException">Escaped line breaks run on further than can be held back: nothing more may be sent. Every later call throws too, and <see cref="Flush"/> writes nothing.</exception>
    public void Process(ReadOnlySpan<byte> input, Stream output)
    {
        if (_stopped)
            throw new BrokerRedactionException(); // what follows may be the rest of the value
        if (input.IsEmpty)
            return;
        var data = new byte[_carry.Length + input.Length];
        _carry.CopyTo(data, 0);
        input.CopyTo(data.AsSpan(_carry.Length));
        CryptographicOperations.ZeroMemory(_carry);
        var safeEnd = Math.Min(data.Length - Window, Escaped.HoldFrom(data)); // a match starting before this fits in data
        var i = 0;
        var emitted = 0;
        while (i < safeEnd)
        {
            var length = MatchAt(data, i);
            if (length > 0)
            {
                output.Write(data, emitted, i - emitted);
                output.Write(Replacement);
                i += length;
                emitted = i;
            }
            else
            {
                i++;
            }
        }
        if (i < emitted)
            i = emitted;
        output.Write(data, emitted, Math.Max(i, emitted) - emitted);
        _carry = data[Math.Max(i, emitted)..];
        CryptographicOperations.ZeroMemory(data);
        if (_carry.Length > Math.Max(Window, Escaped.MaxHeld))
        {
            // What is held may begin the value: nothing is left for a Flush.
            CryptographicOperations.ZeroMemory(_carry);
            _carry = [];
            _stopped = true;
            throw new BrokerRedactionException();
        }
    }

    /// <summary>Redacts and writes the held-back bytes (the end of the body); none are left once <see cref="Process"/> has thrown a <see cref="BrokerRedactionException"/>.</summary>
    public void Flush(Stream output)
    {
        ReadOnlySpan<byte> data = _carry;
        var i = 0;
        var emitted = 0;
        while (i < data.Length)
        {
            var length = MatchAt(data, i);
            if (length > 0)
            {
                output.Write(data[emitted..i]);
                output.Write(Replacement);
                i += length;
                emitted = i;
            }
            else
            {
                i++;
            }
        }
        output.Write(data[emitted..]);
        CryptographicOperations.ZeroMemory(_carry);
        _carry = [];
    }

    /// <summary>Zeroes the forms and the window (the end of the request).</summary>
    public void Clear()
    {
        Escaped.Clear();
        ClearForms();
    }

    /// <summary><see cref="Clear"/> without <see cref="Escaped"/>, which its caller keeps.</summary>
    internal void ClearForms()
    {
        foreach (var form in _forms)
            CryptographicOperations.ZeroMemory(form);
        CryptographicOperations.ZeroMemory(_carry);
        _carry = [];
    }
}

/// <summary>#537: the output can't be redacted (<see cref="BrokerEscapedValue.MaxHeld"/>), so the rest of it must not be sent.</summary>
public sealed class BrokerRedactionException() : IOException("The output can't be redacted: an escaped line break runs on too long.");
