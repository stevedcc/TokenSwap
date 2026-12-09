using System.Text;
using TswapCli;

namespace TswapTests;

/// <summary>
/// FIDO2 plan, task 6: a scripted controlling terminal (<see cref="ITerminal"/>) for in-process command tests. Lines
/// are answered in order, whether read echoed (<see cref="ReadLine"/>) or as a secret (<see cref="ReadSecret"/>); the
/// end of the script is the end of input. Everything written to it is kept in <see cref="Text"/>, and each read is
/// logged with the prompt text written just before it.
/// </summary>
internal sealed class FakeTerminal(params string[] lines) : ITerminal
{
    private readonly Queue<string> _lines = new(lines);
    private readonly StringBuilder _text = new();
    private int _promptStart;

    /// <summary>Everything written to the terminal.</summary>
    public string Text => _text.ToString();

    /// <summary>Each read: whether it was a secret, and the text written since the previous read (its prompt).</summary>
    public List<(bool Secret, string Prompt)> Reads { get; } = [];

    /// <summary>How many times the command opened the terminal.</summary>
    public int Opens { get; private set; }

    /// <summary>How many times it closed it again.</summary>
    public int Disposals { get; private set; }

    /// <summary>The <see cref="CommandContext.Terminal"/> seam for this terminal: counts each open.</summary>
    public ITerminal Open()
    {
        Opens++;
        return this;
    }

    /// <summary>Runs at each read, before it is answered (e.g. to see what the command had printed by then).</summary>
    public Action? OnRead { get; set; }

    public void Enqueue(params ReadOnlySpan<string> more)
    {
        foreach (var line in more)
            _lines.Enqueue(line);
    }

    public void Write(string text) => _text.Append(text);

    public string? ReadLine() => Next(secret: false);

    public byte[]? ReadSecret() => Next(secret: true) is { } line
        ? line.StartsWith(RawPrefix, StringComparison.Ordinal) ? Convert.FromHexString(line[RawPrefix.Length..]) : Encoding.UTF8.GetBytes(line)
        : null;

    /// <summary>Brief B3c (#171): the scripted answers <see cref="ReadAnswer"/> gives, in order; none left is the end of input.</summary>
    public Queue<TerminalAnswer> Answers { get; } = new();

    /// <summary>Brief B3c (#171): queues a typed line (its ASCII bytes) as the next answer.</summary>
    public void Answer(string line) => Answers.Enqueue(new TerminalAnswer(AnswerOutcome.Line, Encoding.ASCII.GetBytes(line)));

    /// <summary>Brief B3c (#171): queues an answer of these exact bytes.</summary>
    public void AnswerBytes(params byte[] line) => Answers.Enqueue(new TerminalAnswer(AnswerOutcome.Line, line));

    /// <summary>Brief B3c (#171): how many times <see cref="ReadAnswer"/> was called.</summary>
    public int AnswerReads { get; private set; }

    /// <summary>Brief B3c (#171), review r2: every line buffer <see cref="ReadAnswer"/> handed out (the caller zeroes them).</summary>
    public List<byte[]> Handed { get; } = [];

    /// <summary>Brief B3c (#171): what <see cref="SessionId"/> answers (null: it can't be read).</summary>
    public int? Session { get; set; } = 4242;

    /// <summary>Brief B3c (#171): what <see cref="InForeground"/> answers.</summary>
    public bool? Foreground { get; set; } = true;

    /// <summary>
    /// Brief B3c (#171): as the real read writes it, bracketed paste on, the prompt, then (after the scripted answer)
    /// bracketed paste off and a line feed.
    /// </summary>
    public TerminalAnswer ReadAnswer(string prompt)
    {
        AnswerReads++;
        _text.Append("\x1b[?2004h").Append(prompt);
        OnRead?.Invoke();
        Reads.Add((true, _text.ToString(_promptStart, _text.Length - _promptStart)));
        _promptStart = _text.Length;
        var answer = Answers.TryDequeue(out var next) ? next : new TerminalAnswer(AnswerOutcome.EndOfInput, null);
        _text.Append("\x1b[?2004l\n");
        _promptStart = _text.Length;
        if (answer.Line is not { } line)
            return answer;
        var handed = (byte[])line.Clone();
        Handed.Add(handed);
        return answer with { Line = handed };
    }

    public int? SessionId() => Session;

    public bool? InForeground() => Foreground;

    /// <summary>Brief T54: a scripted line that <see cref="ReadSecret"/> answers with these exact bytes (any, UTF-8 or not).</summary>
    public static string Raw(params byte[] bytes) => RawPrefix + Convert.ToHexString(bytes);

    private const string RawPrefix = "raw-bytes-hex:";

    public void Dispose() => Disposals++;

    private string? Next(bool secret)
    {
        OnRead?.Invoke();
        Reads.Add((secret, _text.ToString(_promptStart, _text.Length - _promptStart)));
        _promptStart = _text.Length;
        return _lines.TryDequeue(out var line) ? line : null;
    }
}
