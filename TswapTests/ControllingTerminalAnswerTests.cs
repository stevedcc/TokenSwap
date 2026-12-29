using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using TswapCli;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief B3c (#171), Task 1: <see cref="ControllingTerminal.UnixTty.ReadAnswer"/> against a real pseudo-terminal the test
/// opened (never the test process's own terminal): bracketed paste around the prompt and the read, a known-clean line mode,
/// the foreground checks (through the <c>foreground</c> seam: the pty is not this process's controlling terminal), and a
/// resume taken as a take-over. The resume row sends SIGCONT to the test process, as
/// <see cref="ControllingTerminalPtyTests"/> does; the assembly runs one collection at a time.
/// </summary>
[Collection(StaticSeamCollection.Name)]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
public sealed class ControllingTerminalAnswerTests : IDisposable
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    private const string PasteOn = "\x1b[?2004h";
    private const string PasteOff = "\x1b[?2004l";
    private const string Prompt = "Type it: ";

    // Linux termios (include/uapi/asm-generic/termbits.h and termbits-common.h, v6.17).
    private const uint Ignbrk = 0x1, Parmrk = 0x8, Inpck = 0x10, Istrip = 0x20, Iuclc = 0x200, Ixon = 0x400, Ixany = 0x800, Ixoff = 0x1000;
    private const uint Isig = 0x1, Icanon = 0x2, Echo = 0x8, EchoNl = 0x40, Iexten = 0x8000, Extproc = 0x10000;
    private const int CcOffset = 17;

    private readonly Pty? _pty = OperatingSystem.IsLinux() || OperatingSystem.IsMacOS() ? Pty.Open() : null;

    public void Dispose()
    {
        ControllingTerminal.UnixTty.ZeroedForTests = null;
        _pty?.Dispose();
    }

    private Pty Terminal => _pty ?? throw new InvalidOperationException("no pty on this OS");

    /// <summary>What a descriptor of this process is open on (<c>/proc/self/fd</c>'s link); null when it isn't open.</summary>
    private static string? FdTarget(int fd)
    {
        try
        {
            return new FileInfo($"/proc/self/fd/{fd}").LinkTarget;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private static uint Flag(byte[] t, int offset) => BitConverter.ToUInt32(t, offset);

    [LinuxFact]
    public async Task Line()
    {
        var before = Terminal.Attr();
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, calls, foreground: () => true)!;

        var read = Task.Run(() => tty.ReadAnswer(Prompt));
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        var during = Terminal.Attr();
        TextAssert.Has(Terminal.Shown(Wait, Prompt), Prompt);
        Terminal.Type("bearer\r");

        var answer = await read.WaitAsync(Wait);
        Assert.Equal(AnswerOutcome.Line, answer.Outcome);
        Assert.True(Encoding.ASCII.GetString(answer.Line!) == "bearer", "the line read");
        var shown = Terminal.Shown(Wait, PasteOff);
        Assert.True(shown.StartsWith(PasteOn + Prompt, StringComparison.Ordinal), "the text starts otherwise");
        Assert.True(shown.IndexOf(PasteOff, StringComparison.Ordinal) > shown.IndexOf(Prompt, StringComparison.Ordinal), "paste off after the prompt");
        Assert.Equal(0u, Flag(during, 12) & (Echo | EchoNl));
        Assert.True(Flag(before, 0) == Flag(Terminal.Attr(), 0) && Flag(before, 12) == Flag(Terminal.Attr(), 12), "flags put back");
    }

    [LinuxFact]
    public async Task PasteMarkers_Returned()
    {
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, calls, foreground: () => true)!;

        var read = Task.Run(() => tty.ReadAnswer(Prompt));
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        Terminal.TypeBytes(0x1b, 0x5b, 0x32, 0x30, 0x30, 0x7e, (byte)'x', 0x1b, 0x5b, 0x32, 0x30, 0x31, 0x7e, (byte)'\r');

        var answer = await read.WaitAsync(Wait);
        Assert.Equal(AnswerOutcome.Line, answer.Outcome);
        Assert.True(answer.Line!.SequenceEqual<byte>([0x1b, 0x5b, 0x32, 0x30, 0x30, 0x7e, (byte)'x', 0x1b, 0x5b, 0x32, 0x30, 0x31, 0x7e]),
            "the line read, markers included");
    }

    [LinuxFact]
    public async Task EndOfInput()
    {
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, calls, foreground: () => true)!;

        var read = Task.Run(() => tty.ReadAnswer(Prompt));
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        Terminal.TypeBytes(0x04); // Ctrl+D at the start of the line

        var answer = await read.WaitAsync(Wait);
        Assert.Equal(AnswerOutcome.EndOfInput, answer.Outcome);
        Assert.Null(answer.Line);
        TextAssert.Has(Terminal.Shown(Wait, PasteOff), PasteOff);
    }

    /// <summary>
    /// #549: Ctrl+D in the middle of a line only hands over what was typed so far, so Enter still ends the line; a second
    /// Ctrl+D ends it as Enter would. Either way the whole line is compared with the setting, never a part of it.
    /// </summary>
    [LinuxTheory]
    [InlineData("abc\u0004\r")]
    [InlineData("abc\u0004def\r")]
    [InlineData("abc\u0004\u0004")]
    public async Task EndOfInput_MidLine(string typed)
    {
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, calls, foreground: () => true)!;

        var read = Task.Run(() => tty.ReadAnswer(Prompt));
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        Terminal.Type(typed);

        var answer = await read.WaitAsync(Wait);
        Assert.Equal(AnswerOutcome.Line, answer.Outcome);
        Assert.Equal(string.Concat(typed.Where(char.IsAsciiLetter)), Encoding.ASCII.GetString(answer.Line!));
    }

    [LinuxTheory]
    [InlineData(false)]
    [InlineData(null)]
    public void NotForeground_Before(bool? foreground)
    {
        var calls = new CountingTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, calls, foreground: () => foreground)!;

        var answer = tty.ReadAnswer(Prompt);

        Assert.Equal(AnswerOutcome.NotForeground, answer.Outcome);
        Assert.Equal("", Terminal.ShownNow());
        Assert.Equal(0, calls.Sets);
    }

    [LinuxFact]
    public async Task TakenOver_Cont()
    {
        var before = Terminal.Attr();
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, calls, foreground: () => true)!;

        var read = Task.Run(() => tty.ReadAnswer(Prompt));
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        Assert.Equal(0, kill(Environment.ProcessId, SigCont));

        var answer = await read.WaitAsync(Wait); // before: the read waited for a line
        Assert.Equal(AnswerOutcome.TakenOver, answer.Outcome);
        Assert.Null(answer.Line);
        var shown = Terminal.Shown(Wait, PasteOff);
        TextAssert.Has(shown, PasteOff);
        TextAssert.Lacks(shown, ControllingTerminal.UnixTty.ResumedText);
        Assert.True(Flag(before, 0) == Flag(Terminal.Attr(), 0) && Flag(before, 12) == Flag(Terminal.Attr(), 12), "flags put back");
    }

    /// <summary>
    /// Review r2 (MiMo F1; controller ruling 2026-12-09): a read that doesn't end normally restores the terminal with
    /// TCSAFLUSH, so a part line typed before it ends never reaches whatever reads the terminal next (under sudo's
    /// !use_pty, the operator's shell and its history).
    /// </summary>
    [LinuxTheory]
    [InlineData("cont")]
    [InlineData("exception")]
    public async Task Interrupted_FlushesTypedInput(string how)
    {
        // The read's poll is held, so a typed line stays unread; the test waits until the line discipline holds it (a pty
        // hands typed bytes over asynchronously, so acting at once could flush before they arrive) and then ends the read.
        var termios = new ObservedTermios();
        var calls = new RecordingCalls { GatedPoll = true, PollThrowsOnRelease = how == "exception" };
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, termios, foreground: () => true, answerCalls: calls)!;

        var read = Task.Run(() => tty.ReadAnswer(Prompt));
        Assert.True(termios.FirstSet.Wait(Wait), "the read never set its terminal mode");
        Terminal.Type("typed\n");
        var until = DateTime.UtcNow + Wait;
        while (Terminal.InputQueued() == 0)
            Assert.True(DateTime.UtcNow < until, "the typed line never reached the terminal side");
        if (how == "cont")
        {
            Assert.Equal(0, kill(Environment.ProcessId, SigCont));
            Assert.True(termios.SecondSet.Wait(Wait), "the resume handler never restored the settings");
            calls.PollThrows.Set(); // the poll then answers "the pipe is readable", as the handler's byte makes it
            Assert.Equal(AnswerOutcome.TakenOver, (await read.WaitAsync(Wait)).Outcome);
            // The mode, the resume handler's restore and the finally's restore: every one flushes.
            Assert.True(termios.Whens.Count >= 3 && termios.Whens.All(w => w == 2), "a restore didn't flush");
        }
        else
        {
            calls.PollThrows.Set();
            await Assert.ThrowsAsync<IOException>(() => read.WaitAsync(Wait));
        }
        Terminal.Type("\n"); // ends whatever line is queued on the terminal side
        var next = Terminal.ReadTerminalLine(Wait);
        Assert.True(next == "\n", $"{how}: the typed line survived the read");
    }

    [LinuxFact]
    public async Task LongLine_Cancels()
    {
        var calls = new EndlessCalls();
        var termios = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, termios, foreground: () => true, answerCalls: calls)!;

        var answer = await Task.Run(() => tty.ReadAnswer(Prompt)).WaitAsync(TimeSpan.FromSeconds(60));

        Assert.Equal(AnswerOutcome.EndOfInput, answer.Outcome);
        Assert.Null(answer.Line);
        Assert.True(calls.Reads <= TswapCore.Extract.ExtractInputs.MaxFileBytes + 1, "the read stopped at the cap");
    }

    [LinuxTheory]
    [InlineData(false)]
    [InlineData(null)]
    public async Task TakenOver_ForegroundAfter(bool? after)
    {
        var zeroed = new List<byte[]>();
        ControllingTerminal.UnixTty.ZeroedForTests = b => zeroed.Add((byte[])b.Clone());
        var asked = 0;
        var calls = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, calls,
            foreground: () => Interlocked.Increment(ref asked) == 1 ? true : after)!;

        var read = Task.Run(() => tty.ReadAnswer(Prompt));
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        Terminal.Type("bearer\r");

        var answer = await read.WaitAsync(Wait);
        Assert.Equal(AnswerOutcome.TakenOver, answer.Outcome);
        Assert.Null(answer.Line);
        var line = Assert.Single(zeroed);
        Assert.True(line.Length >= "bearer".Length && line.All(b => b == 0), "the line read was zeroed");
    }

    [LinuxFact]
    public void SettingsFail()
    {
        Terminal.Type("typed\r");
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, new FailingGet(), foreground: () => true)!;

        var answer = tty.ReadAnswer(Prompt);

        Assert.Equal(AnswerOutcome.EndOfInput, answer.Outcome);
        Assert.Null(answer.Line);
    }

    [LinuxFact]
    public async Task Exception_PasteOff()
    {
        var before = Terminal.Attr();
        var calls = new RecordingCalls { ThrowOnRead = true };
        var termios = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, termios, foreground: () => true, answerCalls: calls)!;

        var read = Task.Run(() => tty.ReadAnswer(Prompt));
        Assert.True(termios.FirstSet.Wait(Wait), "the read never set its terminal mode");
        Terminal.Type("x\r"); // after the mode's TCSAFLUSH, so the poll wakes and the read throws
        await Assert.ThrowsAsync<IOException>(() => read.WaitAsync(Wait));

        var shown = Terminal.Shown(Wait, PasteOff);
        Assert.True(shown.IndexOf(PasteOn, StringComparison.Ordinal) is >= 0 and var on
            && shown.IndexOf(PasteOff, StringComparison.Ordinal) > on, "paste off after paste on");
        Assert.True(Flag(before, 0) == Flag(Terminal.Attr(), 0) && Flag(before, 12) == Flag(Terminal.Attr(), 12), "flags put back");
        Assert.Equal(2, calls.Pipe.Count);
        // #549: by the pipe's identity, not its number, which another thread may have been given meanwhile.
        Assert.StartsWith("pipe:[", calls.PipeId, StringComparison.Ordinal);
        Assert.All(calls.Pipe, fd => Assert.NotEqual(calls.PipeId, FdTarget(fd)));
    }

    [LinuxFact]
    public async Task SelfPipe_NonBlocking()
    {
        var calls = new RecordingCalls();
        var termios = new ObservedTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, termios, foreground: () => true, answerCalls: calls)!;

        var read = Task.Run(() => tty.ReadAnswer(Prompt));
        Assert.True(termios.FirstSet.Wait(Wait), "the read never set its terminal mode");
        Assert.Equal(2, calls.Pipe.Count);
        Assert.Equal(0x800, fcntl(calls.Pipe[1], FGetFl, 0) & 0x800); // O_NONBLOCK on the write end
        Assert.All(calls.Pipe, fd => Assert.Equal(1, fcntl(fd, FGetFd, 0) & 1)); // FD_CLOEXEC on both
        Terminal.Type("x\r");

        Assert.Equal(AnswerOutcome.Line, (await read.WaitAsync(Wait)).Outcome);
    }

    [LinuxFact]
    public async Task CleanLineMode()
    {
        var preset = Terminal.Attr();
        BitConverter.TryWriteBytes(preset.AsSpan(0), Flag(preset, 0) | Istrip | Iuclc | Ixon);
        BitConverter.TryWriteBytes(preset.AsSpan(12), Flag(preset, 12) | Iexten);
        preset[CcOffset + 2] = (byte)'x'; // VERASE
        preset[CcOffset + 3] = (byte)'y'; // VKILL
        preset[CcOffset + 15] = (byte)'z'; // VLNEXT
        Terminal.SetAttr(preset);
        var calls = new CapturingTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, calls, foreground: () => true)!;

        var read = Task.Run(() => tty.ReadAnswer(Prompt));
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        Terminal.Type("XyzQ\r");
        var answer = await read.WaitAsync(Wait);

        var mode = calls.First!;
        Assert.Equal(0u, Flag(mode, 0) & (Ignbrk | Parmrk | Inpck | Istrip | Iuclc | Ixon | Ixany | Ixoff));
        Assert.Equal(0u, Flag(mode, 12) & (Iexten | Extproc | Echo | EchoNl));
        Assert.Equal(Icanon | Isig, Flag(mode, 12) & (Icanon | Isig));
        byte[] expected = [0x03, 0x1c, 0x7f, 0x15, 0x04, 0, 0, 0, 0, 0, 0x1a, 0, 0, 0, 0, 0, 0];
        int[] forced = [0, 1, 2, 3, 4, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        Assert.All(forced, i => Assert.Equal(expected[i], mode[CcOffset + i]));
        Assert.Equal(AnswerOutcome.Line, answer.Outcome);
        Assert.True(Encoding.ASCII.GetString(answer.Line!) == "XyzQ", "the line read");
    }

    [LinuxFact]
    public async Task TermiosChanged_DuringRead()
    {
        var zeroed = new List<byte[]>();
        ControllingTerminal.UnixTty.ZeroedForTests = b => zeroed.Add((byte[])b.Clone());
        var calls = new ObservedTermios();
        var changed = new ChangedAfterRead(calls);
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, changed, foreground: () => true)!;

        var read = Task.Run(() => tty.ReadAnswer(Prompt));
        Assert.True(calls.FirstSet.Wait(Wait), "the read never set its terminal mode");
        Terminal.Type("bearer\r");

        var answer = await read.WaitAsync(Wait);
        Assert.Equal(AnswerOutcome.TakenOver, answer.Outcome);
        Assert.Null(answer.Line);
        Assert.True(zeroed.Count == 1 && zeroed[0].All(b => b == 0), "the line read was zeroed");
    }

    [UnixFact("no PosixSignalRegistration handlers on Windows")]
    public void Handlers_Listed()
    {
        var written = new List<byte[]>();
        var restored = 0;
        var handlers = ControllingTerminal.UnixTty.AnswerHandlers(b => written.Add(b.ToArray()), () => restored++);

        Assert.Equal([PosixSignal.SIGINT, PosixSignal.SIGTERM, PosixSignal.SIGQUIT, PosixSignal.SIGHUP, PosixSignal.SIGCONT],
            handlers.Select(h => h.Signal));
        foreach (var (signal, handler) in handlers.Take(4))
        {
            written.Clear();
            var before = restored;
            handler(new PosixSignalContext(signal));
            Assert.Equal(Encoding.ASCII.GetBytes(PasteOff), Assert.Single(written));
            Assert.Equal(before + 1, restored);
        }
    }

    [MacFact]
    public void MacOs_Throws()
    {
        var calls = new CountingTermios();
        using var tty = ControllingTerminal.UnixTty.OpenPath(Terminal.TerminalPath, calls, foreground: () => true)!;

        Assert.Throws<PlatformNotSupportedException>(() => tty.ReadAnswer(Prompt));
        Assert.Equal(0, calls.Gets + calls.Sets);
        Assert.Equal("", Terminal.ShownNow());
    }

    [Fact]
    public void TerminalAnswer_ToString_PrintsTheOutcomeOnly()
    {
        var answer = new TerminalAnswer(AnswerOutcome.Line, Encoding.ASCII.GetBytes("bearer"));
        Assert.Equal("TerminalAnswer(Line)", answer.ToString());
    }

    private static readonly int SigCont = OperatingSystem.IsMacOS() ? 19 : 18;
    private const int FGetFd = 1, FGetFl = 3;

    [DllImport("libc", SetLastError = true)]
    private static extern int kill(int pid, int signal);

    [DllImport("libc", SetLastError = true)]
    private static extern int fcntl(int fd, int cmd, int arg);

    /// <summary>tcgetattr fails: the read sets no mode and reads nothing.</summary>
    private sealed class FailingGet : ControllingTerminal.UnixTty.ITermiosCalls
    {
        public int Get(int fd, Span<byte> termios) => -1;

        public int Set(int fd, int when, ReadOnlySpan<byte> termios) => throw new InvalidOperationException("no mode is set after a failed tcgetattr");
    }

    /// <summary>The real calls, counted.</summary>
    private sealed class CountingTermios : ControllingTerminal.UnixTty.ITermiosCalls
    {
        public int Gets, Sets;

        public int Get(int fd, Span<byte> termios)
        {
            Gets++;
            return Pty.GetAttr(fd, termios);
        }

        public int Set(int fd, int when, ReadOnlySpan<byte> termios)
        {
            Sets++;
            return Pty.SetAttr(fd, when, termios);
        }
    }

    /// <summary>The real calls; the first tcsetattr's buffer is kept.</summary>
    private sealed class CapturingTermios : ControllingTerminal.UnixTty.ITermiosCalls
    {
        public byte[]? First;
        public ManualResetEventSlim FirstSet { get; } = new();

        public int Get(int fd, Span<byte> termios) => Pty.GetAttr(fd, termios);

        public int Set(int fd, int when, ReadOnlySpan<byte> termios)
        {
            var result = Pty.SetAttr(fd, when, termios);
            if (First is null)
            {
                First = termios.ToArray();
                FirstSet.Set();
            }
            return result;
        }
    }

    /// <summary>The real calls, except that the second tcgetattr (the one after the read) reports ISTRIP set.</summary>
    private sealed class ChangedAfterRead(ControllingTerminal.UnixTty.ITermiosCalls inner) : ControllingTerminal.UnixTty.ITermiosCalls
    {
        private int _gets;

        public int Get(int fd, Span<byte> termios)
        {
            var result = inner.Get(fd, termios);
            if (Interlocked.Increment(ref _gets) == 2)
                BitConverter.TryWriteBytes(termios, BitConverter.ToUInt32(termios) | Istrip);
            return result;
        }

        public int Set(int fd, int when, ReadOnlySpan<byte> termios) => inner.Set(fd, when, termios);
    }

    /// <summary>Review r2 (GLM M5): a terminal that answers 'x' for ever, with no line end.</summary>
    private sealed class EndlessCalls : ControllingTerminal.UnixTty.IAnswerCalls
    {
        private readonly ControllingTerminal.UnixTty.IAnswerCalls _inner = ControllingTerminal.UnixTty.LibcAnswerCalls.Instance;
        public long Reads;

        public int Pipe2(Span<int> fds, int flags) => _inner.Pipe2(fds, flags);

        public int Poll(int fd, int pipeReadFd) => 1;

        public int Read(int fd, Span<byte> into)
        {
            Reads++;
            into[0] = (byte)'x';
            return 1;
        }

        public int Write(int fd, ReadOnlySpan<byte> bytes) => _inner.Write(fd, bytes);
    }

    /// <summary>The default calls, recording the self-pipe's fds; optionally the first read throws.</summary>
    private sealed class RecordingCalls : ControllingTerminal.UnixTty.IAnswerCalls
    {
        private readonly ControllingTerminal.UnixTty.IAnswerCalls _inner = ControllingTerminal.UnixTty.LibcAnswerCalls.Instance;
        public readonly List<int> Pipe = [];
        /// <summary>The pipe behind both descriptors, <c>pipe:[inode]</c>.</summary>
        public string? PipeId;
        public bool ThrowOnRead;

        public int Pipe2(Span<int> fds, int flags)
        {
            var result = _inner.Pipe2(fds, flags);
            if (result == 0)
            {
                Pipe.AddRange([fds[0], fds[1]]);
                PipeId = FdTarget(fds[0]);
            }
            return result;
        }

        /// <summary>
        /// With <see cref="GatedPoll"/>, the poll waits for <see cref="PollThrows"/>, then throws (an exception mid-read)
        /// when <see cref="PollThrowsOnRelease"/>, or else answers that the self-pipe is readable (a take-over).
        /// </summary>
        public bool GatedPoll, PollThrowsOnRelease;
        public ManualResetEventSlim PollThrows { get; } = new();

        public int Poll(int fd, int pipeReadFd)
        {
            if (!GatedPoll)
                return _inner.Poll(fd, pipeReadFd);
            Assert.True(PollThrows.Wait(Wait), "the test never released the poll");
            return PollThrowsOnRelease ? throw new IOException("poll failed") : 2;
        }

        public int Read(int fd, Span<byte> into) => ThrowOnRead ? throw new IOException("read failed") : _inner.Read(fd, into);

        public int Write(int fd, ReadOnlySpan<byte> bytes) => _inner.Write(fd, bytes);
    }
}
