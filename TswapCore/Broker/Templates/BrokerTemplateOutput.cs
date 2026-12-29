using System.Security.Cryptography;

namespace TswapCore.Broker.Templates;

/// <summary>
/// A template's output on its way to the caller (brief T9 decision 6): stdout and stderr go through
/// <b>one</b> redactor state, in the order they were read, so a secret split across the two streams
/// is still caught; then they are counted against <c>max_output_bytes</c>.
/// <list type="bullet">
/// <item>Redaction comes first, on bytes: every known form of every secret the template used (the
/// forms of T8's <see cref="BrokerRedactor"/>), longest first, replaced by <c>[REDACTED]</c>; a
/// replacement goes to the stream the match started in.</item>
/// <item>Then the cut: output beyond the limit is read and discarded (the child keeps running), and
/// the held-back window is dropped at the cut, never flushed, so no fragment of a secret that the
/// cut separated from its end can leak.</item>
/// </list>
/// Nothing is buffered beyond the window (longest form − 1 bytes). Brief T63 (#417): a line break in a form
/// (<c>\r\n</c>, <c>\n</c> or a lone <c>\r</c>) matches any line break in the output, in any mix; the forms include
/// their CRLF spellings, so the window still holds every match. #537: a secret spelled with JSON or YAML escapes is found
/// too (<see cref="BrokerEscapedValue"/>), and output with escapes near its end may be held back further.
/// </summary>
public sealed class BrokerTemplateOutput
{
    private readonly byte[][] _forms;
    private readonly bool[] _firstByte = new bool[256];
    private readonly List<BrokerEscapedValue> _escaped = [];
    private readonly int _window;
    private readonly int _maxHeld;
    private readonly long _max;
    private readonly Func<BrokerOutputKind, ReadOnlyMemory<byte>, ValueTask> _emit;
    private byte[] _carry = [];
    private BrokerOutputKind[] _carryKinds = [];

    /// <param name="secrets">Copies of the secrets; this zeroes them once their forms are built.</param>
    public BrokerTemplateOutput(IEnumerable<byte[]> secrets, long maxBytes, Func<BrokerOutputKind, ReadOnlyMemory<byte>, ValueTask> emit)
    {
        List<byte[]> forms = [];
        foreach (var secret in secrets)
        {
            if (secret.Length == 0)
                continue;
            var redactor = BrokerRedactor.ForSecret(secret, null);
            foreach (var form in redactor.Forms)
                if (!forms.Any(f => f.AsSpan().SequenceEqual(form)))
                    forms.Add(form.ToArray());
            _escaped.Add(redactor.Escaped);
            redactor.ClearForms();
            CryptographicOperations.ZeroMemory(secret); // fix round 1 (GLM 7, MiMo M1): the caller's copy too
        }
        _forms = [.. forms.OrderByDescending(f => f.Length)];
        foreach (var f in _forms)
            BrokerRedactor.MarkFirstBytes(f, _firstByte);
        _window = _forms.Length == 0 ? 0 : _forms[0].Length - 1;
        _maxHeld = _escaped.Select(static e => e.MaxHeld).Append(_window).Max();
        _max = maxBytes;
        _emit = emit;
    }

    /// <summary>Bytes the child wrote (both streams).</summary>
    public long BytesIn { get; private set; }

    /// <summary>Bytes passed on (after redaction, at most the limit).</summary>
    public long BytesOut { get; private set; }

    /// <summary>True when output was cut: at the limit, or where it could no longer be redacted (#537).</summary>
    public bool Truncated { get; private set; }

    /// <summary>#537: whether it was truncated because it couldn't be redacted any further, not for its length.</summary>
    public bool Unredactable { get; private set; }

    /// <summary>Takes a chunk the child wrote to <paramref name="kind"/>.</summary>
    public async ValueTask WriteAsync(BrokerOutputKind kind, ReadOnlyMemory<byte> chunk)
    {
        BytesIn += chunk.Length;
        if (Truncated || chunk.IsEmpty)
            return; // read and discarded
        var data = new byte[_carry.Length + chunk.Length];
        var kinds = new BrokerOutputKind[data.Length];
        _carry.CopyTo(data, 0);
        _carryKinds.CopyTo(kinds, 0);
        chunk.Span.CopyTo(data.AsSpan(_carry.Length));
        kinds.AsSpan(_carry.Length).Fill(kind);
        CryptographicOperations.ZeroMemory(_carry);

        var safeEnd = data.Length - _window; // a match starting before this fits in data
        foreach (var escaped in _escaped)
            safeEnd = Math.Min(safeEnd, escaped.HoldFrom(data));
        var i = 0;
        var emitted = 0;
        while (i < safeEnd && !Truncated)
        {
            var length = MatchAt(data, i);
            if (length == 0)
            {
                i++;
                continue;
            }
            await EmitRunsAsync(data, kinds, emitted, i).ConfigureAwait(false);
            await EmitAsync(kinds[i], BrokerRedactor.Replacement).ConfigureAwait(false);
            i += length;
            emitted = i;
        }
        var keepFrom = Math.Max(Math.Max(i, emitted), safeEnd < 0 ? 0 : Math.Min(safeEnd, data.Length));
        if (!Truncated)
            await EmitRunsAsync(data, kinds, emitted, keepFrom).ConfigureAwait(false);
        // #537: an escaped line break runs on further than can be held back: cut there.
        Unredactable = !Truncated && data.Length - keepFrom > _maxHeld;
        Truncated |= Unredactable;
        if (Truncated)
        {
            // The cut: the held-back window is dropped, never flushed.
            _carry = [];
            _carryKinds = [];
        }
        else
        {
            _carry = data[keepFrom..];
            _carryKinds = kinds[keepFrom..];
        }
        CryptographicOperations.ZeroMemory(data);
    }

    /// <summary>The end of the output: the held-back window is redacted and passed on (unless the output was cut).</summary>
    public async ValueTask CompleteAsync()
    {
        if (!Truncated)
        {
            var data = _carry;
            var i = 0;
            var emitted = 0;
            while (i < data.Length && !Truncated)
            {
                var length = MatchAt(data, i);
                if (length == 0)
                {
                    i++;
                    continue;
                }
                await EmitRunsAsync(data, _carryKinds, emitted, i).ConfigureAwait(false);
                await EmitAsync(_carryKinds[i], BrokerRedactor.Replacement).ConfigureAwait(false);
                i += length;
                emitted = i;
            }
            if (!Truncated)
                await EmitRunsAsync(data, _carryKinds, emitted, data.Length).ConfigureAwait(false);
        }
        Clear();
    }

    /// <summary>Zeroes the forms and the window.</summary>
    public void Clear()
    {
        foreach (var f in _forms)
            CryptographicOperations.ZeroMemory(f);
        foreach (var escaped in _escaped)
            escaped.Clear();
        CryptographicOperations.ZeroMemory(_carry);
        _carry = [];
        _carryKinds = [];
    }

    /// <summary>
    /// The data bytes the first form (longest first) that matches at <paramref name="i"/> covers, or 0; brief T63 (#417):
    /// any line break matches any line break (<see cref="BrokerRedactor.MatchLength"/>). #537: or a secret in JSON or YAML
    /// escapes there, when that is longer.
    /// </summary>
    private int MatchAt(ReadOnlySpan<byte> data, int i)
    {
        var longest = 0;
        foreach (var escaped in _escaped)
            longest = Math.Max(longest, escaped.MatchLength(data, i));
        if (_firstByte[data[i]])
            foreach (var form in _forms)
                if (BrokerRedactor.MatchLength(form, data, i) is var length and > 0)
                    return Math.Max(length, longest);
        return longest;
    }

    /// <summary>Passes on data[from..to), split where the stream changes.</summary>
    private async ValueTask EmitRunsAsync(byte[] data, BrokerOutputKind[] kinds, int from, int to)
    {
        var start = from;
        for (var j = from; j <= to && !Truncated; j++)
        {
            if (j < to && kinds[j] == kinds[start])
                continue;
            if (j > start)
                await EmitAsync(kinds[start], data.AsMemory(start, j - start)).ConfigureAwait(false);
            start = j;
        }
    }

    /// <summary>Counts and passes on <paramref name="bytes"/>, cutting at the limit.</summary>
    private async ValueTask EmitAsync(BrokerOutputKind kind, ReadOnlyMemory<byte> bytes)
    {
        if (Truncated || bytes.IsEmpty)
            return;
        var room = _max - BytesOut;
        if (bytes.Length > room)
        {
            Truncated = true;
            bytes = bytes[..(int)Math.Max(0, room)];
        }
        if (bytes.IsEmpty)
            return;
        BytesOut += bytes.Length;
        // A copy: the caller's buffer is zeroed after this call.
        await _emit(kind, bytes.ToArray()).ConfigureAwait(false);
    }
}
