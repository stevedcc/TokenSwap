using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using TswapCli;
using Xunit;

namespace TswapTests;

// Brief B3c (#171), Task 1: the pseudo-terminal pair and the observed termios calls, moved here from
// ControllingTerminalPtyTests (unchanged) so ControllingTerminalAnswerTests uses them too.

/// <summary>The real tcgetattr/tcsetattr, with events for the first and second tcsetattr.</summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal sealed class ObservedTermios : ControllingTerminal.UnixTty.ITermiosCalls
{
    private int _sets;

    public ManualResetEventSlim FirstSet { get; } = new();
    public ManualResetEventSlim SecondSet { get; } = new();

    public int Get(int fd, Span<byte> termios) => Pty.GetAttr(fd, termios);

    /// <summary>Brief B3c (#171), review r2: each tcsetattr's optional action, in order (0 TCSANOW, 2 TCSAFLUSH).</summary>
    public System.Collections.Concurrent.ConcurrentQueue<int> Whens { get; } = new();

    public int Set(int fd, int when, ReadOnlySpan<byte> termios)
    {
        Whens.Enqueue(when);
        var result = Pty.SetAttr(fd, when, termios);
        switch (Interlocked.Increment(ref _sets))
        {
            case 1: FirstSet.Set(); break;
            case 2: SecondSet.Set(); break;
        }
        return result;
    }
}

/// <summary>A pseudo-terminal pair: the test types on the controller side, tswap reads the terminal side.</summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal sealed class Pty : IDisposable
{
    private const int ORdWr = 2;
    private const int TcsaNow = 0;
    private static int ONoCtty => OperatingSystem.IsMacOS() ? 0x20000 : 0x100;
    private static int IflagOffset => 0;
    private static int LflagOffset => OperatingSystem.IsMacOS() ? 24 : 12;
    private static ulong Icanon => OperatingSystem.IsMacOS() ? 0x100UL : 0x2UL;
    private const ulong Echo = 0x8;
    private const ulong Icrnl = 0x100;
    private static ulong EchoNlFlag => OperatingSystem.IsMacOS() ? 0x10UL : 0x40UL;

    private readonly int _controller;
    private readonly int _terminal; // kept open so the terminal side's settings stay while tswap opens and closes it
    private readonly StringBuilder _shown = new();

    public string TerminalPath { get; }

    /// <summary>The terminal side's descriptor, held open by the pair (#293: tcflush on it).</summary>
    public int TerminalFd => _terminal;

    private Pty(int controller, int terminal, string path) => (_controller, _terminal, TerminalPath) = (controller, terminal, path);

    public static Pty Open()
    {
        var controller = posix_openpt(ORdWr | ONoCtty);
        Assert.True(controller >= 0, "posix_openpt failed");
        Assert.Equal(0, grantpt(controller));
        Assert.Equal(0, unlockpt(controller));
        var path = Marshal.PtrToStringAnsi(ptsname(controller))!;
        var terminal = open(path, ORdWr | ONoCtty);
        Assert.True(terminal >= 0, $"open {path} failed");
        return new Pty(controller, terminal, path);
    }

    /// <summary>What .NET's console leaves after <c>Console.ReadLine</c>: -icanon -icrnl -echo.</summary>
    public void DotNetAfterReadLine()
    {
        var t = new byte[256];
        Assert.Equal(0, GetAttr(_terminal, t));
        Update(t, IflagOffset, v => v & ~Icrnl);
        Update(t, LflagOffset, v => v & ~(Icanon | Echo));
        // VMIN 1, VTIME 0: one byte per read, as .NET sets them (Linux c_cc at byte 17, VMIN 6, VTIME 5;
        // macOS c_cc at byte 32, VMIN 16, VTIME 17).
        if (OperatingSystem.IsMacOS())
            (t[32 + 16], t[32 + 17]) = (1, 0);
        else
            (t[17 + 6], t[17 + 5]) = (1, 0);
        Assert.Equal(0, SetAttr(_terminal, TcsaNow, t));
    }

    /// <summary>ECHONL on: the line end is echoed even with ECHO off.</summary>
    public void EchoNewlines() => SetLocal(EchoNlFlag);

    /// <summary>
    /// ECHO on, also during a read that switched it off: <see cref="ReadEcho"/> then shows that typed characters have
    /// reached the terminal. The kernel delivers them some time after the write, so a flush right after it can miss them.
    /// </summary>
    public void EchoTyping() => SetLocal(Echo);

    private void SetLocal(ulong flag)
    {
        var t = new byte[256];
        Assert.Equal(0, GetAttr(_terminal, t));
        Update(t, LflagOffset, v => v | flag);
        Assert.Equal(0, SetAttr(_terminal, TcsaNow, t));
    }

    public ControllingTerminalPtyTests.TtyFlags Flags()
    {
        var t = new byte[256];
        Assert.Equal(0, GetAttr(_terminal, t));
        var i = Read(t, IflagOffset);
        var l = Read(t, LflagOffset);
        return new ControllingTerminalPtyTests.TtyFlags((l & Icanon) != 0, (i & Icrnl) != 0, (l & Echo) != 0, (l & EchoNlFlag) != 0);
    }

    /// <summary>Brief B3c (#171): the terminal side's whole termios buffer.</summary>
    public byte[] Attr()
    {
        var t = new byte[256];
        Assert.Equal(0, GetAttr(_terminal, t));
        return t;
    }

    /// <summary>Brief B3c (#171): sets the terminal side's termios buffer (TCSANOW).</summary>
    public void SetAttr(byte[] t) => Assert.Equal(0, SetAttr(_terminal, TcsaNow, t));

    /// <summary>
    /// Brief B3c (#171), review r2: one line read on the terminal side (what a shell would read next), within
    /// <paramref name="wait"/>; null when none arrived. The caller types the line end that completes it.
    /// </summary>
    public string? ReadTerminalLine(TimeSpan wait)
    {
        PollFd[] fds = [new() { Fd = _terminal, Events = 1 }]; // POLLIN
        if (poll(fds, 1, (int)wait.TotalMilliseconds) <= 0)
            return null;
        var buffer = new byte[4096];
        var n = (int)read(_terminal, buffer, (nuint)buffer.Length);
        return n <= 0 ? null : Encoding.UTF8.GetString(buffer, 0, n);
    }

    /// <summary>
    /// Brief B3c (#171), review r2: the bytes of complete lines queued on the terminal side (TIOCINQ), so a test waits on a
    /// typed line reaching the line discipline (a pty hands it over asynchronously) before it acts on it.
    /// </summary>
    public int InputQueued()
    {
        Assert.Equal(0, ioctl(_terminal, 0x541B, out var count)); // TIOCINQ (asm-generic/ioctls.h: FIONREAD)
        return count;
    }

    [DllImport("libc", SetLastError = true)] private static extern int ioctl(int fd, nuint request, out int value);

    /// <summary>Brief B3c (#171): writes raw bytes on the controller side, as typed.</summary>
    public void TypeBytes(params byte[] bytes) => Assert.Equal(bytes.Length, (int)write(_controller, bytes, (nuint)bytes.Length));

    /// <summary>
    /// Brief B3c (#171): what is waiting on the controller side now (poll with no timeout: the terminal side's writes are
    /// already in the pty's buffer when the writer's call returned), appended to what <see cref="Shown"/> collected.
    /// </summary>
    public string ShownNow()
    {
        var buffer = new byte[4096];
        while (true)
        {
            PollFd[] fds = [new() { Fd = _controller, Events = 1 }]; // POLLIN
            if (poll(fds, 1, 0) <= 0 || (fds[0].Revents & 1) == 0)
                break;
            var n = (int)read(_controller, buffer, (nuint)buffer.Length);
            if (n <= 0)
                break;
            _shown.Append(Encoding.UTF8.GetString(buffer, 0, n));
        }
        return _shown.ToString();
    }

    public void Type(string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        Assert.Equal(bytes.Length, (int)write(_controller, bytes, (nuint)bytes.Length));
    }

    /// <summary>
    /// Reads the terminal's echo of <paramref name="typed"/> off the controller side, as a terminal emulator does
    /// (#293 fix round). TCSAFLUSH (tcsetattr TIOCSETAF) first drains the terminal's output queue on macOS (XNU
    /// <c>ttioctl</c> calls <c>ttywait</c>), and a pty's output leaves that queue only when the controller reads it;
    /// Linux doesn't wait on a pty. Echo left unread there blocks the read's own tcsetattr for ever on macOS, and
    /// closing the descriptor then waits for that call: the hang of CI run 43901985635.
    /// </summary>
    public void ReadEcho(TimeSpan wait, string typed) => Assert.Contains(typed, Shown(wait, typed));

    /// <summary>What tswap wrote to the terminal so far, read until <paramref name="expected"/> shows or the time is up.</summary>
    public string Shown(TimeSpan wait, string expected)
    {
        var until = DateTime.UtcNow + wait;
        var buffer = new byte[4096];
        while (!_shown.ToString().Contains(expected) && DateTime.UtcNow < until)
        {
            PollFd[] fds = [new() { Fd = _controller, Events = 1 }]; // POLLIN
            if (poll(fds, 1, 200) <= 0)
                continue;
            var n = (int)read(_controller, buffer, (nuint)buffer.Length);
            if (n <= 0)
                break;
            _shown.Append(Encoding.UTF8.GetString(buffer, 0, n));
        }
        return _shown.ToString();
    }

    public void Dispose()
    {
        close(_terminal);
        close(_controller);
    }

    private static ulong Read(byte[] t, int offset) =>
        OperatingSystem.IsMacOS() ? BitConverter.ToUInt64(t, offset) : BitConverter.ToUInt32(t, offset);

    private static void Update(byte[] t, int offset, Func<ulong, ulong> change)
    {
        var value = change(Read(t, offset));
        if (OperatingSystem.IsMacOS())
            BitConverter.TryWriteBytes(t.AsSpan(offset), value);
        else
            BitConverter.TryWriteBytes(t.AsSpan(offset), (uint)value);
    }

    public static int GetAttr(int fd, Span<byte> termios)
    {
        var buffer = new byte[termios.Length];
        var result = tcgetattr(fd, buffer);
        buffer.CopyTo(termios);
        return result;
    }

    public static int SetAttr(int fd, int when, ReadOnlySpan<byte> termios) => tcsetattr(fd, when, termios.ToArray());

    [StructLayout(LayoutKind.Sequential)]
    private struct PollFd
    {
        public int Fd;
        public short Events;
        public short Revents;
    }

    [DllImport("libc", SetLastError = true)] private static extern int posix_openpt(int flags);
    [DllImport("libc", SetLastError = true)] private static extern int grantpt(int fd);
    [DllImport("libc", SetLastError = true)] private static extern int unlockpt(int fd);
    [DllImport("libc", SetLastError = true)] private static extern nint ptsname(int fd);
    [DllImport("libc", SetLastError = true)] private static extern int open(string path, int flags);
    [DllImport("libc", SetLastError = true)] private static extern int close(int fd);
    [DllImport("libc", SetLastError = true)] private static extern nint write(int fd, byte[] buffer, nuint count);
    [DllImport("libc", SetLastError = true)] private static extern nint read(int fd, byte[] buffer, nuint count);
    [DllImport("libc", SetLastError = true)] private static extern int poll([In, Out] PollFd[] fds, nuint count, int timeout);
    [DllImport("libc", SetLastError = true)] private static extern int tcgetattr(int fd, byte[] termios);
    [DllImport("libc", SetLastError = true)] private static extern int tcsetattr(int fd, int when, byte[] termios);
}
