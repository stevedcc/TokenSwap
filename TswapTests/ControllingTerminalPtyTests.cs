using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using TswapCli;
using Xunit;

namespace TswapTests;

/// <summary>
/// #295, #296: <see cref="ControllingTerminal.UnixTty"/> against a real pseudo-terminal, so the kernel's line discipline
/// (canonical mode, CR to NL, erase, the flush on resume) does what it does for a person at a terminal.
/// <para>
/// .NET's own console leaves the terminal non-canonical, without CR-to-NL mapping and with the echo off once it has
/// read a line (<c>Console.ReadLine</c>; measured on .NET 10 and 11, Linux). The guided <c>init</c> reads its answers
/// that way before the FIDO2 PIN, so Enter (CR) never ended the PIN's line, Backspace became part of the PIN, and what
/// was typed before Ctrl+Z was sent with what came after <c>fg</c>. <see cref="DotNetAfterReadLine"/> sets up that
/// state on the pty's terminal side.
/// </para>
/// <para>
/// The resume test sends SIGCONT to the test process. That reaches only reads in flight, and no other class runs at the
/// same time: the assembly runs one collection at a time (xunit.runner.json, pinned by TestRunnerConfigTests).
/// </para>
/// </summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
public sealed class ControllingTerminalPtyTests : IDisposable
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    private readonly Pty? _pty = OperatingSystem.IsLinux() || OperatingSystem.IsMacOS() ? Pty.Open() : null;

    public void Dispose() => _pty?.Dispose();

    [UnixFact("no pseudo-terminals on Windows")]
    public async Task ReadSecret_AfterDotNetReadLine_EnterEndsThePin()
    {
        if (_pty is null)
            throw new UnreachableException("[UnixFact] runs this test only on Linux and macOS");
        _pty.DotNetAfterReadLine();
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(_pty.TerminalPath, calls)!;

        var read = Task.Run(tty.ReadSecret);
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        _pty.Type("1234\r"); // Enter is CR

        var pin = await read.WaitAsync(Wait); // before #296: a TimeoutException, the read waited for LF
        Assert.Equal("1234", Encoding.UTF8.GetString(pin!));
    }

    [UnixFact("no pseudo-terminals on Windows")]
    public async Task ReadSecret_AfterDotNetReadLine_BackspaceErases()
    {
        if (_pty is null)
            throw new UnreachableException("[UnixFact] runs this test only on Linux and macOS");
        _pty.DotNetAfterReadLine();
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(_pty.TerminalPath, calls)!;

        var read = Task.Run(tty.ReadSecret);
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        _pty.Type("12x\x7f" + "34\n"); // a typo, Backspace (DEL), the rest; LF so this test doesn't depend on CR

        var pin = await read.WaitAsync(Wait);
        Assert.Equal("1234", Encoding.UTF8.GetString(pin!)); // before: "12x\x7f34", a wrong PIN sent to the key
    }

    [UnixFact("no pseudo-terminals on Windows")]
    public async Task ReadSecret_PutsTheTerminalBackAsItWas()
    {
        if (_pty is null)
            throw new UnreachableException("[UnixFact] runs this test only on Linux and macOS");
        _pty.DotNetAfterReadLine();
        _pty.EchoNewlines(); // ECHONL on beforehand: the read must switch it off too (review PR #298)
        var before = _pty.Flags();
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(_pty.TerminalPath, calls)!;

        var read = Task.Run(tty.ReadSecret);
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        var during = _pty.Flags();
        _pty.Type("1234\n");
        await read.WaitAsync(Wait);

        Assert.True(during.Canonical && during.CrToNl && !during.Echo && !during.EchoNl, $"during the read: {during}");
        Assert.Equal(before, _pty.Flags()); // .NET's console finds its own settings again
    }

    [UnixFact("no pseudo-terminals on Windows")]
    public async Task ReadSecret_Resume_DiscardsWhatWasTypedBeforeTheStop()
    {
        if (_pty is null)
            throw new UnreachableException("[UnixFact] runs this test only on Linux and macOS");
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(_pty.TerminalPath, calls)!;

        var read = Task.Run(tty.ReadSecret);
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        _pty.EchoTyping();
        _pty.Type("99"); // typed, then Ctrl+Z; the stop itself can't be sent to the test process, its SIGCONT can
        _pty.ReadEcho(Wait, "99"); // it has arrived, so the resume's flush can drop it
        Assert.Equal(0, kill(Environment.ProcessId, SigCont));
        Assert.True(calls.SecondSet.Wait(Wait), "the resume never set the terminal mode again");
        _pty.Type("1234\n"); // fg, then the whole PIN, as the resume text asks

        var pin = await read.WaitAsync(Wait);
        Assert.Equal("1234", Encoding.UTF8.GetString(pin!)); // before #295: "991234"
        Assert.Contains(ControllingTerminal.UnixTty.ResumedText, _pty.Shown(Wait, ControllingTerminal.UnixTty.ResumedText));
    }

    [UnixFact("no pseudo-terminals on Windows")]
    public async Task ReadLine_AfterDotNetReadLine_EnterEndsTheAnswerAndItIsEchoed()
    {
        if (_pty is null)
            throw new UnreachableException("[UnixFact] runs this test only on Linux and macOS");
        _pty.DotNetAfterReadLine();
        var before = _pty.Flags();
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(_pty.TerminalPath, calls)!;

        var read = Task.Run(tty.ReadLine);
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        var during = _pty.Flags();
        _pty.Type("yes\r");

        Assert.Equal("yes", await read.WaitAsync(Wait)); // before #296: a TimeoutException (OfferPin's yes/no)
        Assert.True(during.Canonical && during.CrToNl && during.Echo, $"during the read: {during}");
        Assert.Equal(before, _pty.Flags()); // review PR #298: ReadLine puts .NET's settings back too
    }

    // #293: what a stray touch on a YubiKey's OTP slot types (a one-time code, no Enter), in front of the answer.
    private const string StrayOtp = "cccccdhevenedcf";

    [UnixFact("no pseudo-terminals on Windows")]
    public void Typeahead_DiscardUnix_DropsWhatWasTypedBeforeIt()
    {
        if (_pty is null)
            throw new UnreachableException("[UnixFact] runs this test only on Linux and macOS");
        _pty.Type(StrayOtp);
        _pty.ReadEcho(Wait, StrayOtp); // it has arrived
        Assert.Equal(0, Typeahead.DiscardUnix(_pty.TerminalFd));
        _pty.Type("yes\n");

        // tcgetattr fails, so the read sets no mode and flushes nothing itself: only DiscardUnix dropped the code.
        using var tty = ControllingTerminal.UnixTty.OpenPath(_pty.TerminalPath, new FailingGet())!;
        Assert.Equal("yes", tty.ReadLine()); // without the discard: "cccccdhevenedcfyes"
    }

    [UnixFact("no pseudo-terminals on Windows")]
    public async Task ReadLine_DiscardsWhatWasTypedBeforeTheRead()
    {
        if (_pty is null)
            throw new UnreachableException("[UnixFact] runs this test only on Linux and macOS");
        _pty.Type(StrayOtp);
        _pty.ReadEcho(Wait, StrayOtp);
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(_pty.TerminalPath, calls)!;

        var read = Task.Run(tty.ReadLine);
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        _pty.Type("yes\r");

        Assert.Equal("yes", await read.WaitAsync(Wait)); // TCSAFLUSH (#296) dropped the code
    }

    [UnixFact("no pseudo-terminals on Windows")]
    public async Task ReadSecret_DiscardsWhatWasTypedBeforeTheRead()
    {
        if (_pty is null)
            throw new UnreachableException("[UnixFact] runs this test only on Linux and macOS");
        _pty.Type(StrayOtp);
        _pty.ReadEcho(Wait, StrayOtp);
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(_pty.TerminalPath, calls)!;

        var read = Task.Run(tty.ReadSecret);
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        _pty.Type("1234\n");

        var pin = await read.WaitAsync(Wait);
        Assert.Equal("1234", Encoding.UTF8.GetString(pin!)); // TCSAFLUSH (#296): not a wrong PIN with the code in front
    }

    private static readonly int SigCont = OperatingSystem.IsMacOS() ? 19 : 18;

    [DllImport("libc", SetLastError = true)]
    private static extern int kill(int pid, int signal);

    /// <summary>tcgetattr fails (and tcsetattr is never reached): the read takes the terminal as it is.</summary>
    private sealed class FailingGet : ControllingTerminal.UnixTty.ITermiosCalls
    {
        public int Get(int fd, Span<byte> termios) => -1;

        public int Set(int fd, int when, ReadOnlySpan<byte> termios) => throw new InvalidOperationException("no mode is set after a failed tcgetattr");
    }

    internal readonly record struct TtyFlags(bool Canonical, bool CrToNl, bool Echo, bool EchoNl);
}
