using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace TswapCli;

/// <summary>
/// FIDO2 plan, task 6: the binary's <see cref="ITerminal"/>. "A terminal" is the plan's definition: on Linux and macOS
/// <c>/dev/tty</c> opens (the process has a controlling terminal, whatever stdin, stdout and stderr are); on Windows
/// stdin, stdout or stderr is a console (<c>GetConsoleMode</c> succeeds on its handle). <see cref="Open"/> returns
/// null otherwise. On Linux and macOS secrets are read from <c>/dev/tty</c> with its echo off, so a PIN typed there
/// works while stdin carries <c>--recovery-key-stdin</c>; the echo comes back on after the line, and on SIGINT,
/// SIGTERM, SIGQUIT or SIGHUP during the read (Ctrl+Z stops the process as usual; <c>fg</c> turns the echo off
/// again). On Windows the FIDO2 PIN is Windows' dialog's: this console terminal is only there to say
/// one is present, and it refuses every read.
/// </summary>
internal static partial class ControllingTerminal
{
    /// <summary>The controlling terminal, or null when there is none.</summary>
    public static ITerminal? Open()
    {
        if (OperatingSystem.IsWindows())
            return WindowsConsole.IsPresent() ? new WindowsConsole() : null;
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            return UnixTty.OpenPath("/dev/tty");
        return null;
    }

    /// <summary><c>/dev/tty</c>, through libc: reads one byte at a time, so nothing typed after the line is consumed.</summary>
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    internal sealed partial class UnixTty : ITerminal
    {
        private const int ORdWr = 2;
        private const int EIntr = 4;
        private const int TcsaNow = 0;
        private const int TcsaFlush = 2;
        private const ulong Echo = 0x8;

        // c_iflag (byte 0 on both): ICRNL, INLCR, IGNCR have the same values on Linux and macOS. c_lflag: ICANON and
        // ISIG differ (Linux 0x2 and 0x1, macOS 0x100 and 0x80).
        private const int IflagOffset = 0;
        private const ulong Icrnl = 0x100;
        private const ulong Inlcr = 0x40;
        private const ulong Igncr = 0x80;
        private static ulong Icanon => OperatingSystem.IsMacOS() ? 0x100UL : 0x2UL;
        private static ulong Isig => OperatingSystem.IsMacOS() ? 0x80UL : 0x1UL;
        private static ulong EchoNl => OperatingSystem.IsMacOS() ? 0x10UL : 0x40UL;

        /// <summary>Shown when a read resumes after Ctrl+Z and <c>fg</c> (#295): what was typed before the stop is gone.</summary>
        public const string ResumedText = "(resumed: anything typed before the stop was discarded; type it again from the start) ";

        // struct termios: Linux tcflag_t is 32 bits (c_lflag at byte 12); macOS tcflag_t is unsigned long (c_lflag at
        // byte 24). Both structs are well under this size; only the c_iflag and c_lflag bits of LineMode change.
        private const int TermiosBufferSize = 256;

        /// <summary>Where c_lflag sits in struct termios on this OS.</summary>
        internal static int LflagOffset => OperatingSystem.IsMacOS() ? 24 : 12;

        /// <summary><c>tcgetattr</c> and <c>tcsetattr</c> (a seam: a test makes the echo switch fail).</summary>
        internal interface ITermiosCalls
        {
            int Get(int fd, Span<byte> termios);

            int Set(int fd, int when, ReadOnlySpan<byte> termios);
        }

        private sealed unsafe class LibcTermios : ITermiosCalls
        {
            public static readonly LibcTermios Instance = new();

            public int Get(int fd, Span<byte> termios)
            {
                fixed (byte* p = termios)
                    return tcgetattr(fd, p);
            }

            public int Set(int fd, int when, ReadOnlySpan<byte> termios)
            {
                fixed (byte* p = termios)
                    return tcsetattr(fd, when, p);
            }
        }

        /// <summary>
        /// Brief B3c (#171), D2: the calls <see cref="ReadAnswer"/>'s steps 4-6 make (a seam: a test throws from a read or
        /// records the self-pipe's fds). <see cref="Poll"/> waits on both fds with no timeout: -1 with errno on failure,
        /// else bit 1 when the terminal is readable (or hung up) and bit 2 when the pipe is.
        /// </summary>
        internal interface IAnswerCalls
        {
            int Pipe2(Span<int> fds, int flags);

            int Poll(int fd, int pipeReadFd);

            int Read(int fd, Span<byte> into);

            int Write(int fd, ReadOnlySpan<byte> bytes);
        }

        /// <summary>libc's <c>pipe2</c>, <c>poll</c>, <c>read</c> and <c>write</c>.</summary>
        internal sealed unsafe class LibcAnswerCalls : IAnswerCalls
        {
            public static readonly LibcAnswerCalls Instance = new();

            public int Pipe2(Span<int> fds, int flags)
            {
                fixed (int* p = fds)
                    return pipe2(p, flags);
            }

            public int Poll(int fd, int pipeReadFd)
            {
                var fds = stackalloc PollFd[2];
                fds[0] = new PollFd { Fd = fd, Events = PollIn };
                fds[1] = new PollFd { Fd = pipeReadFd, Events = PollIn };
                var n = poll(fds, 2, -1);
                if (n < 0)
                    return -1;
                return (fds[0].Revents != 0 ? 1 : 0) | (fds[1].Revents != 0 ? 2 : 0);
            }

            public int Read(int fd, Span<byte> into)
            {
                fixed (byte* p = into)
                    return (int)read(fd, p, (nuint)into.Length);
            }

            public int Write(int fd, ReadOnlySpan<byte> bytes)
            {
                fixed (byte* p = bytes)
                    return (int)write(fd, p, (nuint)bytes.Length);
            }
        }

        private const short PollIn = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct PollFd
        {
            public int Fd;
            public short Events;
            public short Revents;
        }

        /// <summary>Brief B3c (#171), D2: test seam, handed each line buffer <see cref="ReadAnswer"/> zeroes, just after it is zeroed.</summary>
        internal static Action<byte[]>? ZeroedForTests;

        private readonly int _fd;
        private readonly ITermiosCalls _termios;
        private readonly Func<bool?>? _foreground;
        private readonly IAnswerCalls _answer;

        private UnixTty(int fd, ITermiosCalls termios, Func<bool?>? foreground, IAnswerCalls answer) =>
            (_fd, _termios, _foreground, _answer) = (fd, termios, foreground, answer);

        /// <summary>
        /// <paramref name="path"/> opened for reading and writing (<c>/dev/tty</c>; a test opens a plain file or a pty's
        /// terminal side), or null. Brief B3c (#171): <paramref name="foreground"/> replaces <see cref="InForeground"/>'s
        /// query (a pty a test opened isn't its controlling terminal), <paramref name="answerCalls"/> the read's calls.
        /// </summary>
        internal static UnixTty? OpenPath(string path, ITermiosCalls? termios = null, Func<bool?>? foreground = null,
            IAnswerCalls? answerCalls = null)
        {
            var flags = ORdWr | (OperatingSystem.IsMacOS() ? 0x1000000 : 0x80000); // O_CLOEXEC
            var fd = open(path, flags);
            return fd < 0 ? null : new UnixTty(fd, termios ?? LibcTermios.Instance, foreground, answerCalls ?? LibcAnswerCalls.Instance);
        }

        /// <summary>Bracketed paste on (<c>ESC [ ? 2 0 0 4 h</c>) and off (<c>ESC [ ? 2 0 0 4 l</c>), written raw.</summary>
        internal static ReadOnlySpan<byte> PasteOn => [0x1b, 0x5b, 0x3f, 0x32, 0x30, 0x30, 0x34, 0x68];

        internal static ReadOnlySpan<byte> PasteOff => [0x1b, 0x5b, 0x3f, 0x32, 0x30, 0x30, 0x34, 0x6c];

        /// <summary>
        /// Brief B3c (#171), D2 step 1: the handlers <see cref="ReadAnswer"/> registers (a seam: a test checks each). SIGINT,
        /// SIGTERM, SIGQUIT and SIGHUP write the paste-off bytes and put the saved settings back; their default action then
        /// ends the process. SIGCONT does the same, then <paramref name="resumed"/> (the read's take-over: under its lock, a
        /// flag and the self-pipe's byte), and cancels .NET's own resume handling, which would put back the settings .NET
        /// holds. SIGTSTP is not intercepted: a handler would swallow the stop.
        /// </summary>
        internal static List<(PosixSignal Signal, Action<PosixSignalContext> Handler)> AnswerHandlers(Action<byte[]> write, Action restore,
            Action? resumed = null)
        {
            void Off()
            {
                write(PasteOff.ToArray());
                restore();
            }

            return
            [
                (PosixSignal.SIGINT, _ => Off()),
                (PosixSignal.SIGTERM, _ => Off()),
                (PosixSignal.SIGQUIT, _ => Off()),
                (PosixSignal.SIGHUP, _ => Off()),
                (PosixSignal.SIGCONT, context =>
                {
                    if (resumed is not null)
                        resumed();
                    else
                        Off();
                    context.Cancel = true;
                }),
            ];
        }

        /// <summary>Brief B3c (#171), D2: <c>tcgetsid</c> of the terminal; null for an error or a result of 0 or less.</summary>
        public int? SessionId()
        {
            var sid = tcgetsid(_fd);
            return sid > 0 ? sid : null;
        }

        /// <summary>
        /// Brief B3c (#171), D2 step 2: <c>tcgetpgrp(fd) &gt; 0 &amp;&amp; tcgetpgrp(fd) == getpgrp()</c>; null when <c>tcgetpgrp</c>
        /// fails (<c>-ENOTTY</c>: not this process's controlling terminal), false when there is no foreground group (0) or
        /// it is another group. The <c>foreground</c> seam of <see cref="OpenPath"/> replaces the query.
        /// </summary>
        public bool? InForeground()
        {
            if (_foreground is not null)
                return _foreground();
            var group = tcgetpgrp(_fd);
            if (group < 0)
                return null;
            var own = getpgrp();
            if (own < 0)
                return null;
            return group > 0 && group == own;
        }

        // Brief B3c (#171), D2 step 3 (Linux include/uapi/asm-generic/termbits.h and termbits-common.h at v6.17; x86-64 and
        // arm64 share them): c_iflag and c_lflag bits cleared, and c_cc (offset 17) set to INIT_C_CC's defaults
        // (include/linux/termios_internal.h) or disabled (__DISABLED_CHAR, '\0', include/linux/tty.h).
        private const uint AnswerIflagCleared = 0x1 | 0x8 | 0x10 | 0x20 | 0x200 | 0x400 | 0x800 | 0x1000; // IGNBRK PARMRK INPCK ISTRIP IUCLC IXON IXANY IXOFF
        private const uint AnswerLflagCleared = 0x8000 | 0x10000; // IEXTEN EXTPROC
        private const int CcOffset = 17;
        private const int CcForced = 17; // c_cc[0..16]

        private static readonly (int Index, byte Value)[] AnswerCc =
        [
            (0, 0x03), (1, 0x1c), (2, 0x7f), (3, 0x15), (4, 0x04), (10, 0x1a), // VINTR VQUIT VERASE VKILL VEOF VSUSP
            (8, 0), (9, 0), (11, 0), (12, 0), (13, 0), (14, 0), (15, 0), (16, 0), // VSTART VSTOP VEOL VREPRINT VDISCARD VWERASE VLNEXT VEOL2
        ];

        /// <summary>
        /// Brief B3c (#171), D2 step 3: a known-clean mode, never the inherited one: <see cref="LineMode"/> without echo, then
        /// the input transforms, flow control, <c>IEXTEN</c> and <c>EXTPROC</c> cleared and the special characters set to the
        /// kernel's defaults or disabled. Linux only (the only platform that reads an answer).
        /// </summary>
        internal static byte[] AnswerMode(byte[] saved)
        {
            var mode = LineMode(saved, echo: false);
            WriteFlag(mode, IflagOffset, ReadFlag(mode, IflagOffset) & ~(ulong)AnswerIflagCleared);
            WriteFlag(mode, LflagOffset, ReadFlag(mode, LflagOffset) & ~(ulong)AnswerLflagCleared);
            foreach (var (index, value) in AnswerCc)
                mode[CcOffset + index] = value;
            return mode;
        }

        /// <summary>The fields step 3 forces: c_iflag, c_lflag and c_cc[0..16].</summary>
        private static bool SameForcedFields(byte[] a, byte[] b) =>
            ReadFlag(a, IflagOffset) == ReadFlag(b, IflagOffset) && ReadFlag(a, LflagOffset) == ReadFlag(b, LflagOffset)
            && a.AsSpan(CcOffset, CcForced).SequenceEqual(b.AsSpan(CcOffset, CcForced));

        private void WriteRaw(ReadOnlySpan<byte> bytes)
        {
            var done = 0;
            while (done < bytes.Length)
            {
                var n = _answer.Write(_fd, bytes[done..]);
                if (n < 0 && Marshal.GetLastPInvokeError() == EIntr)
                    continue;
                if (n <= 0)
                    return; // the terminal went away: nothing more can be shown
                done += n;
            }
        }

        private static void Zero(byte[] line)
        {
            CryptographicOperations.ZeroMemory(line);
            ZeroedForTests?.Invoke(line);
        }

        /// <summary>
        /// Brief B3c (#171), D2: the answer's read, in the brief's order. Linux only: macOS throws before any call
        /// (<c>pipe2</c> doesn't exist there, and rule add refuses on macOS anyway).
        /// </summary>
        public TerminalAnswer ReadAnswer(string prompt)
        {
            if (!OperatingSystem.IsLinux())
                throw new PlatformNotSupportedException("The answer read needs Linux.");
            // Step 1: the saved settings before any handler, so no handler can restore an unread, all-zero mode.
            var saved = new byte[TermiosBufferSize];
            if (_termios.Get(_fd, saved) != 0)
                return new(AnswerOutcome.EndOfInput, null);
            Span<int> pipe = stackalloc int[2];
            const int PipeFlags = 0x80000 | 0x800; // O_CLOEXEC | O_NONBLOCK (include/uapi/asm-generic/fcntl.h)
            if (_answer.Pipe2(pipe, PipeFlags) != 0)
                return new(AnswerOutcome.EndOfInput, null); // fail closed: no resume could be seen
            var (pipeRead, pipeWrite) = (pipe[0], pipe[1]);
            var gate = new Lock();
            var finished = false;
            var stopped = 0;

            // Review r2 (MiMo F1; controller ruling 2026-12-09, a deliberate fail-closed change from the brief's TCSANOW,
            // as #295's ReadSecret resume): every abnormal restore (a fatal signal's handler, the resume's take-over)
            // flushes, so a part line typed before it never reaches what reads the terminal next (under sudo's !use_pty,
            // the operator's shell and its history).
            void Restore() => _termios.Set(_fd, TcsaFlush, saved);

            void Resumed()
            {
                lock (gate)
                {
                    if (finished)
                        return; // the read is over
                    Volatile.Write(ref stopped, 1);
                    WriteRaw(PasteOff);
                    Restore();
                    ReadOnlySpan<byte> one = [1];
                    _answer.Write(pipeWrite, one); // non-blocking: a full pipe (EAGAIN) already signals
                }
            }

            var registrations = new List<PosixSignalRegistration>();
            try
            {
                foreach (var (signal, handler) in AnswerHandlers(b => WriteRaw(b), Restore, Resumed))
                    registrations.Add(PosixSignalRegistration.Create(signal, handler));
                // Step 2: the foreground, before anything is written or set (a background tcsetattr would stop us).
                if (InForeground() is not true)
                    return new(AnswerOutcome.NotForeground, null);
                return ReadInMode(prompt, saved, ref stopped, pipeRead, gate, ref finished);
            }
            finally
            {
                foreach (var registration in registrations)
                    registration.Dispose();
                close(pipeRead);
                close(pipeWrite);
            }
        }

        /// <summary>D2 steps 3 to 7, with step 6's restore on every path.</summary>
        private TerminalAnswer ReadInMode(string prompt, byte[] saved, ref int stopped, int pipeRead, Lock gate, ref bool finished)
        {
            var mode = AnswerMode(saved);
            var completed = false;
            try
            {
                // Step 3: TCSAFLUSH drops anything typed before the prompt; a failure is a cancel (nothing read with echo on).
                if (_termios.Set(_fd, TcsaFlush, mode) != 0)
                    return new(AnswerOutcome.EndOfInput, null);
                // Step 4: paste on, then the prompt, both written straight to the fd before the read starts.
                WriteRaw(PasteOn);
                WriteRaw(Encoding.UTF8.GetBytes(prompt));
                // Step 5.
                var line = ReadAnswerLine(ref stopped, pipeRead);
                if (line is null)
                    return new(AnswerOutcome.EndOfInput, null);
                if (line.Outcome is not AnswerOutcome.Line)
                    return line;
                // Step 7, before the settings go back: a stop, a lost foreground, or a changed line discipline is a take-over.
                var after = new byte[TermiosBufferSize];
                if (Volatile.Read(ref stopped) != 0 || InForeground() is not true || _termios.Get(_fd, after) != 0
                    || !SameForcedFields(after, mode))
                {
                    Zero(line.Line!);
                    return new(AnswerOutcome.TakenOver, null);
                }
                completed = true;
                return line;
            }
            finally
            {
                // Step 6, every exit path: paste off, the saved settings, the Enter the terminal didn't echo. Review r2
                // (MiMo F1): TCSANOW only after a line read normally; every other exit flushes what was typed.
                lock (gate)
                {
                    finished = true;
                    WriteRaw(PasteOff);
                    _termios.Set(_fd, completed ? TcsaNow : TcsaFlush, saved);
                    WriteRaw("\n"u8);
                }
            }
        }

        /// <summary>D2 step 5: poll the terminal and the self-pipe; one byte per read; LF ends the line, a trailing CR dropped.</summary>
        private TerminalAnswer? ReadAnswerLine(ref int stopped, int pipeRead)
        {
            var buffer = new byte[64];
            var length = 0;
            Span<byte> one = stackalloc byte[1];
            var returned = false;
            try
            {
                while (true)
                {
                    var ready = _answer.Poll(_fd, pipeRead);
                    if (ready < 0)
                    {
                        if (Marshal.GetLastPInvokeError() == EIntr)
                            continue;
                        return null;
                    }
                    if ((ready & 2) != 0 || Volatile.Read(ref stopped) != 0)
                        return new(AnswerOutcome.TakenOver, null);
                    if ((ready & 1) == 0)
                        continue;
                    var n = _answer.Read(_fd, one);
                    if (n < 0 && Marshal.GetLastPInvokeError() == EIntr)
                        continue;
                    if (n <= 0)
                    {
                        if (length == 0)
                            return null;
                        break;
                    }
                    if (one[0] == (byte)'\n')
                        break;
                    if (length == buffer.Length)
                    {
                        var bigger = new byte[(int)Math.Min((long)buffer.Length * 2, TswapCore.Extract.ExtractInputs.MaxFileBytes + 1)];
                        buffer.CopyTo(bigger, 0);
                        CryptographicOperations.ZeroMemory(buffer);
                        buffer = bigger;
                    }
                    buffer[length++] = one[0];
                    // Review r2 (GLM M5): no answer is longer than a file extract reads; past that, a cancel.
                    if (length > TswapCore.Extract.ExtractInputs.MaxFileBytes)
                        return null;
                }
                if (length > 0 && buffer[length - 1] == (byte)'\r')
                    length--;
                var line = buffer[..length];
                returned = true;
                return new(AnswerOutcome.Line, line);
            }
            finally
            {
                one.Clear();
                CryptographicOperations.ZeroMemory(buffer);
                if (!returned && length > 0)
                    ZeroedForTests?.Invoke(buffer);
            }
        }

        public void Write(string text)
        {
            var bytes = Encoding.UTF8.GetBytes(text);
            var done = 0;
            while (done < bytes.Length)
            {
                var n = WriteBytes(bytes.AsSpan(done));
                if (n < 0 && Marshal.GetLastPInvokeError() == EIntr)
                    continue;
                if (n <= 0)
                    return; // the terminal went away: nothing more can be shown
                done += n;
            }
        }

        /// <summary>
        /// One answer (yes/no, a key's number), echoed. #296: the line is read in the terminal's line mode
        /// (<see cref="LineMode"/>), whatever .NET's console left behind, and the settings are put back afterwards;
        /// anything typed before the prompt is discarded. A file or a terminal whose settings can't be changed is read
        /// as it is.
        /// </summary>
        public string? ReadLine()
        {
            var saved = new byte[TermiosBufferSize];
            var lineMode = _termios.Get(_fd, saved) == 0 ? LineMode(saved, echo: true) : null;
            var changed = lineMode is not null && _termios.Set(_fd, TcsaFlush, lineMode) == 0;
            byte[]? bytes;
            try
            {
                bytes = ReadBytesLine();
            }
            finally
            {
                if (changed)
                    _termios.Set(_fd, TcsaNow, saved);
            }
            if (bytes is null)
                return null;
            try
            {
                return Encoding.UTF8.GetString(bytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        public byte[]? ReadSecret()
        {
            var saved = new byte[TermiosBufferSize];
            // Fail closed: echo that can't be switched off would show the secret, so nothing is read (a cancel).
            if (_termios.Get(_fd, saved) != 0)
                return null;
            // #296: the terminal's line mode with the echo off. .NET's console leaves the terminal non-canonical and
            // without CR-to-NL once it has read a line (the guided init's answers): read as it is, Enter (CR) never
            // ended the line and Backspace went into the PIN.
            var quiet = LineMode(saved, echo: false);

            int Apply(byte[] termios, int when) => _termios.Set(_fd, when, termios);

            void Restore() => Apply(saved, TcsaNow);

            // Signals during the read (final review; measured on .NET 10, see the fix report): a handler registered
            // for SIGINT, SIGTERM, SIGQUIT or SIGHUP keeps the signal's default action, so the process still ends
            // (Ctrl+C exits 130) and the handler only puts the echo back first. SIGTSTP (Ctrl+Z) is deliberately not
            // intercepted: a handler for it swallows the stop, so the read went on with the echo restored and a PIN
            // typed after Ctrl+Z was echoed. With the default action the process really stops (the shell puts its own
            // terminal settings back while it is stopped), and on SIGCONT (fg) the echo goes off again. That handler
            // cancels .NET's own SIGCONT handling, which would otherwise run after it and put back the terminal
            // settings .NET holds, echo on (measured: the PIN typed after fg was echoed).
            using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, _ => Restore());
            using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, _ => Restore());
            using var quit = PosixSignalRegistration.Create(PosixSignal.SIGQUIT, _ => Restore());
            using var hangup = PosixSignalRegistration.Create(PosixSignal.SIGHUP, _ => Restore());
            // Fail closed after a resume too: when the echo can't be switched off again, what is typed next shows, so
            // the read that is pending becomes a cancel (its bytes are zeroed, never returned).
            var echoLost = 0;
            // #295: the resume also discards what was typed before the stop (TCSAFLUSH), which would otherwise be sent
            // in front of what is typed after fg as one wrong PIN, and says so. In canonical mode those bytes are still
            // in the kernel's line buffer (read() hasn't had them: no NL yet), so the flush reaches them; the handler
            // runs on a thread-pool thread while this one blocks in read(), and it runs as fg resumes the process,
            // before a person can type the PIN again. Review PR #298: a SIGCONT is not proof of a Ctrl+Z (kill -CONT),
            // so the text speaks of a resume; and a lock with a finished flag keeps a late handler from setting the
            // quiet mode again after the settings were put back (a sync lock: two tcsetattr calls, no await).
            var gate = new Lock();
            var finished = false;
            using var resume = PosixSignalRegistration.Create(PosixSignal.SIGCONT, context =>
            {
                lock (gate)
                {
                    if (finished)
                        return; // the read is over: .NET's own resume handling applies again
                    if (Apply(quiet, TcsaFlush) != 0)
                        Interlocked.Exchange(ref echoLost, 1);
                    else
                        Write("\n" + ResumedText);
                    context.Cancel = true;
                }
            });
            void Finish()
            {
                lock (gate)
                {
                    finished = true;
                    Restore();
                }
            }
            if (Apply(quiet, TcsaFlush) != 0)
            {
                Finish(); // fail closed: nothing is read with the echo on, so this is a cancel
                return null;
            }
            try
            {
                var line = ReadBytesLine();
                if (Volatile.Read(ref echoLost) == 0)
                    return line;
                if (line is not null)
                    CryptographicOperations.ZeroMemory(line);
                return null;
            }
            finally
            {
                Finish();
                Write("\n"); // the Enter the terminal didn't echo
            }
        }

        /// <summary>
        /// <paramref name="termios"/> in the terminal's line mode: canonical (the kernel edits the line: Backspace
        /// erases, the line ends at NL), CR mapped to NL (Enter ends it), signals on (Ctrl+C, Ctrl+Z, Ctrl+\\), the echo
        /// as <paramref name="echo"/> says. A copy; the other settings are kept.
        /// </summary>
        internal static byte[] LineMode(byte[] termios, bool echo)
        {
            var mode = (byte[])termios.Clone();
            var input = ReadFlag(mode, IflagOffset);
            WriteFlag(mode, IflagOffset, (input | Icrnl) & ~(Inlcr | Igncr));
            var local = ReadFlag(mode, LflagOffset) | Icanon | Isig;
            // With the echo off, ECHONL too (review PR #298): nothing at all is echoed, not even the line end.
            WriteFlag(mode, LflagOffset, echo ? local | Echo : local & ~(Echo | EchoNl));
            return mode;
        }

        private static ulong ReadFlag(byte[] termios, int offset) =>
            OperatingSystem.IsMacOS() ? BitConverter.ToUInt64(termios, offset) : BitConverter.ToUInt32(termios, offset);

        private static void WriteFlag(byte[] termios, int offset, ulong value)
        {
            if (OperatingSystem.IsMacOS())
                BitConverter.TryWriteBytes(termios.AsSpan(offset), value);
            else
                BitConverter.TryWriteBytes(termios.AsSpan(offset), (uint)value);
        }

        /// <summary>One line (without its line ending) as bytes; null at the end of input with nothing typed.</summary>
        private byte[]? ReadBytesLine()
        {
            var buffer = new byte[64];
            var length = 0;
            Span<byte> one = stackalloc byte[1];
            try
            {
                while (true)
                {
                    var n = ReadBytes(one);
                    if (n < 0 && Marshal.GetLastPInvokeError() == EIntr)
                        continue;
                    if (n <= 0)
                    {
                        if (length == 0)
                            return null;
                        break;
                    }
                    if (one[0] == (byte)'\n')
                        break;
                    if (length == buffer.Length)
                    {
                        var bigger = new byte[buffer.Length * 2];
                        buffer.CopyTo(bigger, 0);
                        CryptographicOperations.ZeroMemory(buffer);
                        buffer = bigger;
                    }
                    buffer[length++] = one[0];
                }
                if (length > 0 && buffer[length - 1] == (byte)'\r')
                    length--;
                return buffer[..length];
            }
            finally
            {
                one.Clear();
                CryptographicOperations.ZeroMemory(buffer);
            }
        }

        private unsafe int ReadBytes(Span<byte> into)
        {
            fixed (byte* p = into)
                return (int)read(_fd, p, (nuint)into.Length);
        }

        private unsafe int WriteBytes(ReadOnlySpan<byte> from)
        {
            fixed (byte* p = from)
                return (int)write(_fd, p, (nuint)from.Length);
        }

        public void Dispose() => close(_fd);

        [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
        private static partial int open(string path, int flags);

        [LibraryImport("libc", SetLastError = true)]
        private static unsafe partial nint read(int fd, byte* buffer, nuint count);

        [LibraryImport("libc", SetLastError = true)]
        private static unsafe partial nint write(int fd, byte* buffer, nuint count);

        [LibraryImport("libc", SetLastError = true)]
        private static partial int close(int fd);

        [LibraryImport("libc", SetLastError = true)]
        private static unsafe partial int pipe2(int* fds, int flags);

        [LibraryImport("libc", SetLastError = true)]
        private static partial int tcgetsid(int fd);

        [LibraryImport("libc", SetLastError = true)]
        private static partial int tcgetpgrp(int fd);

        [LibraryImport("libc", SetLastError = true)]
        private static partial int getpgrp();

        [LibraryImport("libc", SetLastError = true)]
        private static unsafe partial int poll(PollFd* fds, nuint count, int timeout);

        [LibraryImport("libc", SetLastError = true)]
        private static unsafe partial int tcgetattr(int fd, byte* termios);

        [LibraryImport("libc", SetLastError = true)]
        private static unsafe partial int tcsetattr(int fd, int optionalActions, byte* termios);
    }

    /// <summary>The console, on Windows: present when one of the standard handles is a console.</summary>
    internal sealed partial class WindowsConsole : ITerminal
    {
        private const int StdInput = -10;
        private const int StdOutput = -11;
        private const int StdError = -12;

        public static bool IsPresent() =>
            IsConsole(StdInput) || IsConsole(StdOutput) || IsConsole(StdError);

        private static bool IsConsole(int which)
        {
            var handle = GetStdHandle(which);
            return handle != 0 && handle != -1 && GetConsoleMode(handle, out _);
        }

        public void Write(string text) => Console.Error.Write(text);

        /// <summary>Never reads: Windows' dialog asks for the PIN and picks the key, so tswap reads nothing here (not stdin either).</summary>
        public const string NeverReads = "Windows' dialog owns PIN entry: tswap reads no PIN or answer from the console on Windows.";

        public string? ReadLine() => throw new InvalidOperationException(NeverReads);

        public byte[]? ReadSecret() => throw new InvalidOperationException(NeverReads);

        public TerminalAnswer ReadAnswer(string prompt) => throw new InvalidOperationException(NeverReads);

        public void Dispose()
        {
        }

        [LibraryImport("kernel32", SetLastError = true)]
        private static partial nint GetStdHandle(int which);

        [LibraryImport("kernel32", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool GetConsoleMode(nint handle, out uint mode);
    }
}
