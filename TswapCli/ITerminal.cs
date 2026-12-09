namespace TswapCli;

/// <summary>
/// FIDO2 plan, task 6: the controlling terminal, where a person answers whatever stdin and stdout carry (the
/// recovery key on stdin, say). The FIDO2 PIN and the questions around it are asked here
/// (<see cref="Fido2PinPrompt"/>). Opened through <see cref="CommandContext.Terminal"/>
/// (<see cref="ControllingTerminal.Open"/> in the binary; a script in tests) and disposed after each use.
/// </summary>
public interface ITerminal : IDisposable
{
    /// <summary>Writes <paramref name="text"/> to the terminal (a prompt, a list to choose from).</summary>
    void Write(string text);

    /// <summary>One line, echoed; null at the end of input.</summary>
    string? ReadLine();

    /// <summary>One line without echo, as UTF-8 bytes the caller zeroes; null at the end of input.</summary>
    byte[]? ReadSecret();

    /// <summary>
    /// Brief B3c (#171), D2: one line typed in this terminal's foreground, bracketed paste on around the prompt and the
    /// read, in a known-clean line mode without echo; a stop and resume, or a lost foreground, is a take-over.
    /// </summary>
    TerminalAnswer ReadAnswer(string prompt) => throw new NotSupportedException();

    /// <summary>Brief B3c (#171), D2: the terminal's session id (tcgetsid), or null when it can't be read.</summary>
    int? SessionId() => null;

    /// <summary>Brief B3c (#171), D2: whether this process's group is the terminal's foreground group; null when it can't be told.</summary>
    bool? InForeground() => null;
}

/// <summary>Brief B3c (#171), D2: how <see cref="ITerminal.ReadAnswer"/> ended.</summary>
public enum AnswerOutcome { Line, EndOfInput, NotForeground, TakenOver }

/// <summary>A read's outcome; Line holds the bytes (the caller zeroes them). ToString prints the outcome only.</summary>
public sealed record TerminalAnswer(AnswerOutcome Outcome, byte[]? Line)
{
    public override string ToString() => $"TerminalAnswer({Outcome})"; // explicit: the synthesised one would print Line (MiMo r3 M5)
}
