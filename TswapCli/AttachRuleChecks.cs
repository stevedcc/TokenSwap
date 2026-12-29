using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Agent;
using TswapCore.Extract;

namespace TswapCli;

/// <summary>
/// Brief B3c (#171), D3: one process's facts for the chain check. ToString prints the pid only; <see cref="Environ"/> is
/// zeroed by the check once read.
/// </summary>
internal sealed record ProcessFacts(int Pid, int ParentPid, byte[] Comm, byte[] Environ)
{
    public override string ToString() => $"ProcessFacts({Pid})";
}

/// <summary>Brief B3c (#171), D3: the process table the chain check reads (a seam).</summary>
internal interface IProcessTable
{
    /// <summary>A process's parent, <c>comm</c> and <c>environ</c>; null when anything can't be read.</summary>
    ProcessFacts? Read(int pid);

    /// <summary>The pid in <c>/proc/self/stat</c>'s first field; null when it can't be read.</summary>
    int? SelfPid();
}

/// <summary>
/// Brief B3c (#171), D3: the real table on Linux. <c>/proc/&lt;pid&gt;</c> is opened as a directory and <c>stat</c>, <c>comm</c>
/// and <c>environ</c> are read with <c>openat</c> relative to it, as <c>PeerIdentity</c> pins a peer: a process that has gone
/// fails the <c>openat</c> or gives an empty <c>environ</c>, never another process's facts.
/// </summary>
internal sealed partial class LinuxProcessTable : IProcessTable
{
    private const int MaxStatBytes = 4096;
    private const int MaxCommBytes = 64;

    private readonly Func<int, string, int, byte[]?>? _reader;
    private readonly Func<Architecture> _architecture;

    /// <param name="reader">A seam: reads one of a process's files (pid, name, at most this many bytes); null for the real /proc.</param>
    /// <param name="architecture">A seam: the processor whose open flags the real reads use (null: this process's).</param>
    public LinuxProcessTable(Func<int, string, int, byte[]?>? reader = null, Func<Architecture>? architecture = null) =>
        (_reader, _architecture) = (reader, architecture ?? (() => RuntimeInformation.ProcessArchitecture));

    public ProcessFacts? Read(int pid)
    {
        if (pid <= 0)
            return null;
        if (_reader is { } reader)
            return Facts(pid, reader(pid, "stat", MaxStatBytes), reader(pid, "comm", MaxCommBytes),
                reader(pid, "environ", (int)ExtractInputs.MaxFileBytes + 1));
        var flags = DirectoryFlags();
        var dir = open($"/proc/{pid.ToString(CultureInfo.InvariantCulture)}", flags);
        if (dir < 0)
            return null;
        try
        {
            return Facts(pid, ReadAt(dir, "stat", MaxStatBytes), ReadAt(dir, "comm", MaxCommBytes),
                ReadAt(dir, "environ", (int)ExtractInputs.MaxFileBytes + 1));
        }
        finally
        {
            close(dir);
        }
    }

    public int? SelfPid()
    {
        if (_reader is null)
            DirectoryFlags(); // review r1 (GLM Minor 3): an unknown processor refuses with its own text before any open
        var stat = _reader is { } reader ? reader(0, "stat", MaxStatBytes) : ReadPath("/proc/self/stat", MaxStatBytes);
        if (stat is null)
            return null;
        var space = Array.IndexOf(stat, (byte)' ');
        return space > 0 ? Digits(stat.AsSpan(0, space)) : null;
    }

    /// <summary>The facts from the three files; null when any is missing or malformed (the environ zeroed then).</summary>
    internal static ProcessFacts? Facts(int pid, byte[]? stat, byte[]? comm, byte[]? environ)
    {
        var parent = stat is null ? null : ParseParent(stat);
        var name = comm is null ? null : ParseComm(comm);
        // MiMo r1 F5: zero bytes is a process with no user memory yet (or one that exited): unreadable, never "no markers".
        if (parent is null || name is null || environ is null || environ.Length == 0 || environ.Length > ExtractInputs.MaxFileBytes)
        {
            if (environ is not null)
                CryptographicOperations.ZeroMemory(environ);
            return null;
        }
        return new ProcessFacts(pid, parent.Value, name, environ);
    }

    /// <summary><c>stat</c>'s parent: the second field after the last <c>)</c> (comm may hold spaces and parentheses), decimal digits only.</summary>
    internal static int? ParseParent(byte[] stat)
    {
        var close = Array.LastIndexOf(stat, (byte)')');
        if (close < 0 || Array.IndexOf(stat, (byte)'(') is var open && open < 0 || open > close)
            return null;
        var text = System.Text.Encoding.ASCII.GetString(stat.AsSpan(close + 1));
        var parts = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 2 ? Digits(System.Text.Encoding.ASCII.GetBytes(parts[1])) : null;
    }

    /// <summary><c>comm</c>: one trailing LF removed, at most 16 bytes, else null.</summary>
    internal static byte[]? ParseComm(byte[] comm)
    {
        var length = comm.Length > 0 && comm[^1] == (byte)'\n' ? comm.Length - 1 : comm.Length;
        return length is > 0 and <= 16 ? comm[..length] : null;
    }

    private static int? Digits(ReadOnlySpan<byte> text)
    {
        if (text.Length is 0 or > 9)
            return null;
        var value = 0;
        foreach (var b in text)
        {
            if (b is < (byte)'0' or > (byte)'9')
                return null;
            value = value * 10 + (b - '0');
        }
        return value;
    }

    // Linux open(2) flags (v6.17): O_RDONLY 0, O_CLOEXEC 0x80000 (asm-generic/fcntl.h); O_DIRECTORY 0x10000 on x86-64
    // (asm-generic) and 0x4000 on arm64 and 32-bit arm (arch/arm64 and arch/arm include/uapi/asm/fcntl.h: 040000).
    // Any other processor's flags aren't checked, so nothing is opened: the check refuses with ArchitectureRefusal, the text
    // the docs give for it (review r1, GLM Minor 3: it used to read as ChainUnreadableRefusal).
    private int DirectoryFlags() => _architecture() switch
    {
        Architecture.X64 => 0x10000 | LinuxFileFlags.Cloexec,
        Architecture.Arm64 or Architecture.Arm or Architecture.Armv6 => 0x4000 | LinuxFileFlags.Cloexec,
        _ => throw new TswapException(AttachRuleChecks.ArchitectureRefusal),
    };

    private static byte[]? ReadAt(int dir, string name, int max)
    {
        var fd = openat(dir, name, LinuxFileFlags.Cloexec);
        return fd < 0 ? null : ReadAll(fd, max);
    }

    private static byte[]? ReadPath(string path, int max)
    {
        var fd = open(path, LinuxFileFlags.Cloexec);
        return fd < 0 ? null : ReadAll(fd, max);
    }

    /// <summary>Reads at most <paramref name="max"/> bytes and closes the fd; null on a read error.</summary>
    private static unsafe byte[]? ReadAll(int fd, int max)
    {
        try
        {
            var buffer = new byte[Math.Min(max, 64 * 1024)];
            var count = 0;
            while (count < max)
            {
                if (count == buffer.Length)
                {
                    var bigger = new byte[Math.Min(max, buffer.Length * 2)];
                    buffer.AsSpan(0, count).CopyTo(bigger);
                    CryptographicOperations.ZeroMemory(buffer);
                    buffer = bigger;
                }
                nint n;
                fixed (byte* p = buffer)
                    n = read(fd, p + count, (nuint)(buffer.Length - count));
                if (n < 0)
                {
                    if (Marshal.GetLastPInvokeError() == 4)
                        continue; // EINTR
                    CryptographicOperations.ZeroMemory(buffer);
                    return null;
                }
                if (n == 0)
                    break;
                count += (int)n;
            }
            var result = buffer[..count];
            CryptographicOperations.ZeroMemory(buffer);
            return result;
        }
        finally
        {
            close(fd);
        }
    }

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int open(string path, int flags);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int openat(int dirfd, string path, int flags);

    [LibraryImport("libc", SetLastError = true)]
    private static unsafe partial nint read(int fd, byte* buffer, nuint count);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int close(int fd);
}

/// <summary>
/// Brief B3c (#171), D1 step 1 and D3: the checks of <c>rule add|move attach-setting</c> before the rules file, the vault
/// and the prompt, in the brief's order; every refusal is a <see cref="TswapException"/> (exit 1) with nothing read or
/// written. Each seam is an internal static field a test sets inside <see cref="Scope"/>.
/// </summary>
internal static class AttachRuleChecks
{
    public const string MacOsRefusal =
        "rule add|move attach-setting needs Linux: macOS can't turn off TIOCSTI, so a process started from this terminal could type the answer.";

    public const string IncompleteRefusal =
        "rule add|move attach-setting need tswap to prove this is the system's own namespaces, and " + NamespaceProbe.CatchAllReason
        + ". Nothing was read or written.";

    public const string MountRefusal =
        "rule add|move attach-setting need tswap to prove this is the system's own mount namespace (Linux 6.17 or later, outside any container): the checks it makes read /proc by path. Nothing was read or written.";

    public const string SudoUserRefusal =
        "rule add|move attach-setting runs under sudo from the vault user's own login: as root without SUDO_USER (a root login, su, or a service) there is no vault user whose key could check the value. Nothing was read or written.";

    public const string NoInvokingUserRefusal =
        "rule add|move attach-setting couldn't tell which user ran sudo. Nothing was read or written.";

    public const string TiocstiRefusal =
        "rule add|move attach-setting needs dev.tty.legacy_tiocsti set to 0, so no process but root can type into this terminal: run sudo sysctl -w dev.tty.legacy_tiocsti=0 and keep it in a file under /etc/sysctl.d/. Nothing was read or written.";

    public const string NoTerminalRefusal =
        "rule add|move attach-setting asks for the value on a terminal, and this process has none. Nothing was read or written.";

    /// <summary>Brief B3d (#171), D4: the rules file's path in a text (a marked hole in the template tests).</summary>
    private static string RulesPath => OutputRedaction.Path(DetectionRulesFile.Current.Path).Text;

    /// <summary>An operator's list entry in a text (validated printable ASCII without <c>'</c>; a marked hole).</summary>
    private static string Entry(string entry) => OutputRedaction.Path(entry).Text;

    /// <summary>Brief B3d (#171), D4: a built-in terminal found in a chain, not allowed (replaces B3c's MultiplexerRefusal).</summary>
    public static string TerminalRefusal(string name) =>
        $"rule add|move attach-setting refuses to run inside {Shown(name)}: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal {name} (the entry '{name}' in attach_allow_terminals in {RulesPath}). Nothing was recorded.";

    /// <summary>Brief B3d (#171), D4: a process matched one of the operator's variables (the entry as listed, never the value found).</summary>
    public static string VariableRefusal(string entry) =>
        $"rule add|move attach-setting refuses to run here: a process this terminal runs under matches '{Entry(entry)}', which the operator's rules list in attach_terminal_variables in {RulesPath}. If this terminal is safe, remove it: sudo tswap extract rule remove terminal-variable '{Entry(entry)}'. Nothing was recorded.";

    /// <summary>Brief B3d (#171), D4: a process's name matched one of the operator's program prefixes (the entry, never the comm).</summary>
    public static string ProgramRefusal(string entry) =>
        $"rule add|move attach-setting refuses to run here: a process this terminal runs under is named with '{Entry(entry)}', which the operator's rules list in attach_terminal_programs in {RulesPath}. If this terminal is safe, remove it: sudo tswap extract rule remove terminal-program '{Entry(entry)}'. Nothing was recorded.";

    /// <summary>Brief B3d (#171), D4: an allowed terminal found in a chain that otherwise passed.</summary>
    public static string AllowedWarning(string name) =>
        $"Warning: this runs inside {Shown(name)}, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.";

    private static string Shown(string name) => (TerminalMarkers.Find(name) ?? throw new ArgumentException("not one of the thirteen", nameof(name))).Shown;

    public const string ChainUnreadableRefusal =
        "rule add|move attach-setting couldn't check the processes this terminal runs under. Nothing was read or written.";

    public const string ArchitectureRefusal =
        "rule add|move attach-setting doesn't know this processor's open flags, so it can't read the location safely. Nothing was read or written.";

    /// <summary>D4's foreground text: the early check's and the read's <see cref="AnswerOutcome.NotForeground"/>.</summary>
    public const string ForegroundRefusal =
        "rule add|move isn't in its terminal's foreground: run it directly from an interactive shell, not in the background (&), not in a pipeline, and not under a wrapper that starts its own process group; nothing was recorded.";

    // Brief B3d (#171), D2: the ptrace check's texts (after step 10's read, so "Nothing was recorded.").
    public const string PtraceWarning =
        "Warning: kernel.yama.ptrace_scope is 0, so any program running as you can attach to your terminal emulator or shell and type into it, and the terminal checks prove nothing. Fix: sudo sysctl -w kernel.yama.ptrace_scope=1, and keep it in a file under /etc/sysctl.d/ (for example kernel.yama.ptrace_scope = 1 in /etc/sysctl.d/90-ptrace.conf). The operator sets this check with sudo tswap extract rule set ptrace-check off|warn|refuse.";

    public const string PtraceRefusal =
        "rule add|move attach-setting refuses while kernel.yama.ptrace_scope is 0: any program running as you can attach to your terminal emulator or shell and type into it, so the terminal checks would prove nothing. Fix: sudo sysctl -w kernel.yama.ptrace_scope=1, and keep it in a file under /etc/sysctl.d/ (for example kernel.yama.ptrace_scope = 1 in /etc/sysctl.d/90-ptrace.conf). The operator's rules set attach_ptrace_check to refuse; sudo tswap extract rule set ptrace-check warn makes this a warning. Nothing was recorded.";

    public const string YamaAbsentWarning =
        "Warning: /proc/sys/kernel/yama/ptrace_scope can't be read, so Yama is probably off in this kernel: any program running as you can attach to your terminal emulator or shell and type into it, and the terminal checks prove nothing. Fix: run a kernel with the Yama security module enabled (yama listed in /sys/kernel/security/lsm), then set kernel.yama.ptrace_scope to 1; or, if you accept this, keep the warning or turn it off with sudo tswap extract rule set ptrace-check off.";

    public const string YamaAbsentRefusal =
        "rule add|move attach-setting refuses: /proc/sys/kernel/yama/ptrace_scope can't be read, so Yama is probably off in this kernel and any program running as you can attach to your terminal emulator or shell and type into it. Fix: run a kernel with the Yama security module enabled (yama listed in /sys/kernel/security/lsm), then set kernel.yama.ptrace_scope to 1; or, if you accept this, sudo tswap extract rule set ptrace-check warn makes this a warning. Nothing was recorded.";

    /// <summary>#551: the file is there, but what it holds isn't a value Yama prints (a longer file included).</summary>
    public const string YamaUnknownWarning =
        "Warning: /proc/sys/kernel/yama/ptrace_scope holds something other than 0, 1, 2 or 3, so tswap takes it as 0: any program running as you may be able to attach to your terminal emulator or shell and type into it, and the terminal checks prove nothing. Fix: sudo sysctl -w kernel.yama.ptrace_scope=1, and keep it in a file under /etc/sysctl.d/ (for example kernel.yama.ptrace_scope = 1 in /etc/sysctl.d/90-ptrace.conf). The operator sets this check with sudo tswap extract rule set ptrace-check off|warn|refuse.";

    /// <summary><see cref="YamaUnknownWarning"/>'s case under <c>refuse</c>.</summary>
    public const string YamaUnknownRefusal =
        "rule add|move attach-setting refuses: /proc/sys/kernel/yama/ptrace_scope holds something other than 0, 1, 2 or 3, so tswap takes it as 0: any program running as you may be able to attach to your terminal emulator or shell and type into it, so the terminal checks would prove nothing. Fix: sudo sysctl -w kernel.yama.ptrace_scope=1, and keep it in a file under /etc/sysctl.d/ (for example kernel.yama.ptrace_scope = 1 in /etc/sysctl.d/90-ptrace.conf). The operator's rules set attach_ptrace_check to refuse; sudo tswap extract rule set ptrace-check warn makes this a warning. Nothing was recorded.";

    /// <summary>D7: <c>rule move</c> with one location twice, refused before anything is read.</summary>
    public const string MoveSameRefusal = "rule move needs two different locations; to confirm a location's value again, use rule add.";

    // ------------------------------------------------------------------ seams

    internal static Func<CommandContext, bool> SudoEscalated = DefaultSudoEscalated;
    internal static Func<CommandContext, uint?> InvokingUid = DefaultInvokingUid;
    internal static Func<byte[]?> LegacyTiocsti = DefaultLegacyTiocsti;
    internal static IProcessTable Processes = new LinuxProcessTable();
    internal static Func<Architecture> Architecture = DefaultArchitecture;

    /// <summary>Brief B3d (#171), D2: <c>/proc/sys/kernel/yama/ptrace_scope</c>'s bytes (at most 17), null when it can't be read.</summary>
    internal static Func<byte[]?> PtraceScope = DefaultPtraceScope;

    /// <summary>Brief B3d (#171), D2: the default reader's whole-file read of a path (a seam, so a test can count it).</summary>
    internal static Func<string, byte[]?> YamaFileRead = DefaultYamaFileRead;

    private const string YamaPath = "/proc/sys/kernel/yama/ptrace_scope";

#if DEBUG
    /// <summary>Brief B3d (#171), D2: set by the test assembly's module initialiser, so no in-process test reads the real file.</summary>
    internal static bool RealYamaReadForbidden;
#endif

    /// <summary>The default <see cref="PtraceScope"/>: refused first in a test assembly (Debug builds), then the read.</summary>
    internal static byte[]? DefaultPtraceScope()
    {
#if DEBUG
        if (RealYamaReadForbidden)
            throw new InvalidOperationException("the real Yama file in a test");
#endif
        return YamaFileRead(YamaPath);
    }

    /// <summary>
    /// The file's first 17 bytes (Yama prints two, so a longer file is no value of Yama's, whatever follows); null on any
    /// failure (missing, unreadable).
    /// </summary>
    private static byte[]? DefaultYamaFileRead(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var buffer = new byte[17];
            var count = 0;
            int n;
            while (count < buffer.Length && (n = stream.Read(buffer, count, buffer.Length - count)) > 0)
                count += n;
            return buffer[..count];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>D6: a new entry's id, 8 random bytes as 16 lower-case hex (a seam).</summary>
    internal static Func<string> RandomId = DefaultRandomId;

    private static string DefaultRandomId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));

    /// <summary>The one place the command gets its terminal.</summary>
    internal static Func<CommandContext, ITerminal?> Terminal = DefaultTerminal;

    private static bool DefaultSudoEscalated(CommandContext ctx) => ctx.Env.SudoEscalated;

    private static Architecture DefaultArchitecture() => RuntimeInformation.ProcessArchitecture;

    private static ITerminal? DefaultTerminal(CommandContext ctx) => ctx.Terminal?.Invoke();

    /// <summary>The uid <see cref="CliEnvironment.CheckInvokingUser"/> trusts for <c>SUDO_USER</c>/<c>SUDO_UID</c>; null otherwise.</summary>
    private static uint? DefaultInvokingUid(CommandContext ctx)
    {
        if (OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("SUDO_USER") is not { Length: > 0 } user)
            return null;
        var entry = CliEnvironment.CheckInvokingUser(user, Environment.GetEnvironmentVariable("SUDO_UID"), name => UnixPasswd.Lookup(name), out _);
        return entry?.Uid;
    }

    private static byte[]? DefaultLegacyTiocsti()
    {
        try
        {
            return File.ReadAllBytes("/proc/sys/dev/tty/legacy_tiocsti");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Saves every seam (these and the location read's, the command's and the terminal's) and puts each back on dispose.</summary>
    internal static IDisposable Scope() => new SeamScope();

    private sealed class SeamScope : IDisposable
    {
        private readonly Func<CommandContext, bool> _escalated = SudoEscalated;
        private readonly Func<CommandContext, uint?> _invoking = InvokingUid;
        private readonly Func<byte[]?> _tiocsti = LegacyTiocsti;
        private readonly IProcessTable _processes = Processes;
        private readonly Func<Architecture> _architecture = Architecture;
        private readonly Func<byte[]?> _ptrace = PtraceScope;
        private readonly Func<string, byte[]?> _yama = YamaFileRead;
        private readonly Func<CommandContext, ITerminal?> _terminal = Terminal;
        private readonly Action<byte[]>? _zeroed = OperatingSystem.IsWindows() ? null : ControllingTerminal.UnixTty.ZeroedForTests;
        private readonly Func<string> _randomId = RandomId;
        private readonly Action? _afterRename = ExtractAttachRule.AfterRename;
        private readonly AttachLocationRead.ILocationCalls _calls = AttachLocationRead.Calls;
        private readonly Func<string, string?> _validate = AttachLocationRead.ValidateValue;
        private readonly Func<IExtractFileFacts, IExtractFileFacts>? _wrap = AttachLocationRead.WrapFactsForTests;
        private readonly Action<ExtractScanResult>? _result = AttachLocationRead.ResultObserverForTests;
        private readonly Action<byte[]>? _buffer = AttachLocationRead.BufferObserverForTests;

        // Brief B3d (#171), D2: inside a scope the real Yama file is never read; a test that reaches the check sets the seam.
        public SeamScope() => PtraceScope = static () => throw new InvalidOperationException("the real Yama file in a test");

        public void Dispose()
        {
            SudoEscalated = _escalated;
            InvokingUid = _invoking;
            LegacyTiocsti = _tiocsti;
            Processes = _processes;
            Architecture = _architecture;
            PtraceScope = _ptrace;
            YamaFileRead = _yama;
            Terminal = _terminal;
            if (!OperatingSystem.IsWindows())
                ControllingTerminal.UnixTty.ZeroedForTests = _zeroed;
            RandomId = _randomId;
            ExtractAttachRule.AfterRename = _afterRename;
            AttachLocationRead.Calls = _calls;
            AttachLocationRead.ValidateValue = _validate;
            AttachLocationRead.WrapFactsForTests = _wrap;
            AttachLocationRead.ResultObserverForTests = _result;
            AttachLocationRead.BufferObserverForTests = _buffer;
        }
    }

    // ------------------------------------------------------------------ the checks

    /// <summary>
    /// What the checks hand on: the terminal (the caller disposes it), the invoking user's uid, and (brief B3d, D6) the rules
    /// file read at step 10 and the warnings to print before the vault opens (the ptrace one, then the allowed terminals').
    /// </summary>
    internal sealed record Checked(ITerminal Terminal, uint InvokingUid, RulesContent Rules, IReadOnlyList<string> Warnings)
    {
        public override string ToString() => "Checked";
    }

    /// <summary>
    /// D1 step 1 in order: the platform, the locations' grammar (and <c>rule move</c>'s two different locations), both R5
    /// proofs, sudo (the verb's own name), the escalation and the invoking user, <c>legacy_tiocsti</c>, the terminal, the
    /// foreground (B3c's early check), then (brief B3d, D6) the rules file and the ptrace check, the process chains, the
    /// open flags.
    /// </summary>
    internal static Checked Check(CommandContext ctx, string verb, IReadOnlyList<string> locations)
    {
        var platform = DetectionRulesFile.Current.Platform;
        if (platform is ProcessHardening.Platform.Windows)
            throw new TswapException(ExtractCommand.WindowsRefusal);
        if (platform is not ProcessHardening.Platform.Linux)
            throw new TswapException(MacOsRefusal);
        foreach (var location in locations)
            if (AttachEntry.LocationReason(location) is { } reason)
                throw new TswapException($"The location isn't valid: it {reason}.");
        if (locations.Count == 2 && string.Equals(locations[0], locations[1], StringComparison.Ordinal))
            throw new TswapException(MoveSameRefusal);
        var proof = NamespaceProbe.Probe();
        switch (proof.Outcome)
        {
            case NamespaceOutcome.Proved:
                break;
            case NamespaceOutcome.KernelTooOld:
                throw new TswapException(ExtractCommand.KernelRefusal);
            case NamespaceOutcome.ForeignUser:
                throw new TswapException(ExtractCommand.ForeignNamespaceRefusal);
            case NamespaceOutcome.MountUnproved:
                throw new TswapException(MountRefusal);
            default:
                throw new TswapException(IncompleteRefusal);
        }
        ctx.RequireSudo("extract rule " + verb);
        if (!SudoEscalated(ctx))
            throw new TswapException(SudoUserRefusal);
        if (InvokingUid(ctx) is not { } uid)
            throw new TswapException(NoInvokingUserRefusal);
        if (!TiocstiClosed(LegacyTiocsti()))
            throw new TswapException(TiocstiRefusal);
        var terminal = Terminal(ctx) ?? throw new TswapException(NoTerminalRefusal);
        try
        {
            if (terminal.InForeground() is not true)
                throw new TswapException(ForegroundRefusal);
            // Brief B3d (#171), D6: the rules file before the ptrace and chain checks, so its policy steers them.
            var rules = CurrentRules();
            var warnings = new List<string>();
            Ptrace(rules.Terminals, warnings);
            Chains(terminal, rules.Terminals, warnings);
            if (LinuxFileFlags.OpenFlags(Architecture()) is null)
                throw new TswapException(ArchitectureRefusal);
            return new Checked(terminal, uid, rules, warnings);
        }
        catch
        {
            terminal.Dispose();
            throw;
        }
    }

    /// <summary>
    /// D3, parser-first: <c>proc_dobool</c> prints the value through <c>proc_put_long</c> and a line feed, so only the
    /// exact bytes <c>30 0a</c> mean 0; a missing file, <c>"1\n"</c> or any other bytes refuse.
    /// </summary>
    internal static bool TiocstiClosed(byte[]? bytes) => bytes is [0x30, 0x0a];

    /// <summary>
    /// B3c D1.1, moved here by brief B3d (#171), D6 (step 10): the current rules file, trusted and valid, read before the
    /// vault and the prompt; missing is empty (the default policy). Its load warnings aren't printed (a no-op warn).
    /// </summary>
    private static RulesContent CurrentRules()
    {
        var location = DetectionRulesFile.Current;
        var (bytes, _, reason, missing) = DetectionRulesFile.ReadTrusted(location);
        if (missing)
            return RulesContent.Empty;
        if (reason is not null)
            throw new TswapException(DetectionRulesFile.Refusal(reason));
        try
        {
            var (content, error) = DetectionRulesFile.Validate(bytes!, location.Path, operatorFile: true, _ => { });
            if (error is not null)
                throw new TswapException(DetectionRulesFile.Refusal(error.TrimEnd('.')));
            return content!;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// Brief B3d (#171), D2 (step 11): <c>off</c> never reads the seam; at 1-3 nothing; at 0 (or with the file unreadable or holding anything else)
    /// <c>warn</c> adds its warning and <c>refuse</c> throws.
    /// </summary>
    private static void Ptrace(TerminalPolicy policy, List<string> warnings)
    {
        if (policy.Ptrace is PtraceCheck.Off)
            return;
        var scope = PtraceScopeValue(PtraceScope());
        if (scope is > 0)
            return;
        if (policy.Ptrace is PtraceCheck.Refuse)
            throw new TswapException(scope switch { null => YamaAbsentRefusal, 0 => PtraceRefusal, _ => YamaUnknownRefusal });
        warnings.Add(scope switch { null => YamaAbsentWarning, 0 => PtraceWarning, _ => YamaUnknownWarning });
    }

    /// <summary>
    /// Brief B3d (#171), D2, parser-first: Yama's handler prints the value (0-3) and a line feed, so only <c>30 0a</c>,
    /// <c>31 0a</c>, <c>32 0a</c> and <c>33 0a</c> are 0, 1, 2 and 3; null bytes (the file missing or unreadable) are null;
    /// anything else is <see cref="UnknownScope"/>, which counts as 0 with its own text (#551).
    /// </summary>
    internal static int? PtraceScopeValue(byte[]? bytes) => bytes switch
    {
        null => null,
        [0x30, 0x0a] => 0,
        [0x31, 0x0a] => 1,
        [0x32, 0x0a] => 2,
        [0x33, 0x0a] => 3,
        _ => UnknownScope,
    };

    /// <summary>What <see cref="PtraceScopeValue"/> makes of a file that holds no value of Yama's.</summary>
    internal const int UnknownScope = -1;

    /// <summary>
    /// D3: the own chain (this process's parent up to PID 1) and the session chain (the terminal's session leader up to PID
    /// 1); <c>/proc/self/stat</c>'s pid must be this process's first, so every pid is in one numbering. Brief B3d (#171),
    /// D4: with the operator's policy; when both walks pass, one warning per allowed terminal found, in first-seen order.
    /// </summary>
    private static void Chains(ITerminal terminal, TerminalPolicy policy, List<string> warnings)
    {
        if (Processes.SelfPid() is not { } self || self != Environment.ProcessId)
            throw new TswapException(ChainUnreadableRefusal);
        var facts = Processes.Read(self) ?? throw new TswapException(ChainUnreadableRefusal);
        CryptographicOperations.ZeroMemory(facts.Environ);
        var allowed = new List<string>();
        Walk(facts.ParentPid, policy, allowed);
        var session = terminal.SessionId() ?? throw new TswapException(ChainUnreadableRefusal);
        Walk(session, policy, allowed);
        warnings.AddRange(allowed.Select(AllowedWarning));
    }

    private const int MaxSteps = 256;

    /// <summary>From <paramref name="pid"/> up to PID 1 inclusive; ends at a parent of 0; more than 256 steps is unreadable.</summary>
    private static void Walk(int pid, TerminalPolicy policy, List<string> allowed)
    {
        for (var steps = 1; ; steps++)
        {
            if (steps > MaxSteps)
                throw new TswapException(ChainUnreadableRefusal);
            var facts = Processes.Read(pid) ?? throw new TswapException(ChainUnreadableRefusal);
            try
            {
                // MiMo r1 F5: an environ of zero bytes is unreadable, never "no markers" (the real table returns null for
                // it already; this holds for any table).
                if (facts.Environ.Length == 0)
                    throw new TswapException(ChainUnreadableRefusal);
                // Brief B3d (#171), D4: the first refusing match throws; an allowed built-in is recorded, each name once.
                foreach (var match in Matches(facts, policy))
                {
                    if (match.Kind is MatchKind.Builtin && policy.AllowedTerminals.Contains(match.Text, StringComparer.Ordinal))
                    {
                        if (!allowed.Contains(match.Text, StringComparer.Ordinal))
                            allowed.Add(match.Text);
                        continue;
                    }
                    throw new TswapException(match.Kind switch
                    {
                        MatchKind.Builtin => TerminalRefusal(match.Text),
                        MatchKind.Variable => VariableRefusal(match.Text),
                        _ => ProgramRefusal(match.Text),
                    });
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(facts.Environ);
            }
            if (pid == 1 || facts.ParentPid == 0)
                return;
            pid = facts.ParentPid;
        }
    }

    // D3's markers, each from the project's own source or documentation (the brief cites them); brief B3d (#171), D3: read
    // from TerminalMarkers, where they are grouped by terminal (the same set, Markers_EqualB3c).
    private static readonly byte[][] MarkerNames =
        [.. TerminalMarkers.Groups.SelectMany(g => g.Variables).Select(System.Text.Encoding.ASCII.GetBytes)];

    private static readonly (byte[] Name, byte[] Value)[] MarkerValues =
        [.. TerminalMarkers.Groups.SelectMany(g => g.Values).Select(v => (System.Text.Encoding.ASCII.GetBytes(v.Name), System.Text.Encoding.ASCII.GetBytes(v.Value)))];

    private static readonly byte[][] MarkerComms =
        [.. TerminalMarkers.Groups.SelectMany(g => g.Programs).Select(System.Text.Encoding.ASCII.GetBytes)];

    /// <summary>
    /// D3's detection on one process, as bytes, never decoded: an exact marker name (case-sensitive, any value, with or
    /// without <c>=</c>), a <c>TERM_PROGRAM</c> or <c>TERMINAL_EMULATOR</c> entry whose value matches ignoring ASCII case (every
    /// such entry looked at), or a <c>comm</c> that starts with a marker name ignoring ASCII case.
    /// </summary>
    internal static bool Marked(ProcessFacts facts)
    {
        foreach (var comm in MarkerComms)
            if (facts.Comm.Length >= comm.Length && Ascii.EqualsIgnoreCase(facts.Comm.AsSpan(0, comm.Length), comm))
                return true;
        var environ = facts.Environ.AsSpan();
        while (environ.Length > 0)
        {
            var end = environ.IndexOf((byte)0);
            var entry = end < 0 ? environ : environ[..end];
            environ = end < 0 ? [] : environ[(end + 1)..];
            if (entry.Length == 0)
                continue;
            var equals = entry.IndexOf((byte)'=');
            var name = equals < 0 ? entry : entry[..equals];
            foreach (var marker in MarkerNames)
                if (name.SequenceEqual(marker))
                    return true;
            if (equals < 0)
                continue;
            var value = entry[(equals + 1)..];
            foreach (var (markerName, markerValue) in MarkerValues)
                if (name.SequenceEqual(markerName) && Ascii.EqualsIgnoreCase(value, markerValue))
                    return true;
        }
        return false;
    }

    /// <summary>Brief B3d (#171), D4: what a match is: a built-in terminal (its name), or one of the operator's entries.</summary>
    internal enum MatchKind { Builtin, Variable, Program }

    /// <summary>One match: the D3 name (built-in) or the operator's entry as listed; never a byte of the process's.</summary>
    internal sealed record TerminalMatch(MatchKind Kind, string Text);

    /// <summary>
    /// Brief B3d (#171), D4: every match on one process, in <see cref="Marked"/>'s order: the <c>comm</c> first, then each
    /// <c>environ</c> entry in order; within the <c>comm</c> and within one entry, the built-in markers before the operator's.
    /// A name-only variable matches an entry's name (its bytes before the first <c>=</c>, or the whole entry) ordinally; a
    /// value marker also needs an <c>=</c> and the bytes after the first one equal to its value, ASCII case folded, same
    /// length; a program matches a <c>comm</c> that starts with it, ignoring ASCII case.
    /// </summary>
    internal static IReadOnlyList<TerminalMatch> Matches(ProcessFacts facts, TerminalPolicy policy)
    {
        var matches = new List<TerminalMatch>();
        foreach (var group in TerminalMarkers.Groups)
            if (group.Programs.Any(p => StartsIgnoringCase(facts.Comm, p)))
                matches.Add(new(MatchKind.Builtin, group.Name));
        foreach (var program in policy.Programs)
            if (StartsIgnoringCase(facts.Comm, program))
                matches.Add(new(MatchKind.Program, program));
        var environ = facts.Environ.AsSpan();
        while (environ.Length > 0)
        {
            var end = environ.IndexOf((byte)0);
            var entry = end < 0 ? environ : environ[..end];
            environ = end < 0 ? [] : environ[(end + 1)..];
            if (entry.Length == 0)
                continue;
            var equals = entry.IndexOf((byte)'=');
            var name = equals < 0 ? entry : entry[..equals];
            ReadOnlySpan<byte> value = equals < 0 ? [] : entry[(equals + 1)..];
            foreach (var group in TerminalMarkers.Groups)
            {
                var found = false;
                foreach (var marker in group.Variables)
                    found |= AsciiEquals(name, marker);
                if (equals >= 0)
                    foreach (var marker in group.Values)
                        found |= AsciiEquals(name, marker.Name) && AsciiEqualsIgnoringCase(value, marker.Value);
                if (found)
                    matches.Add(new(MatchKind.Builtin, group.Name));
            }
            foreach (var variable in policy.Variables)
            {
                // D1's split at the first '=': the name, and (a value marker) the value, which may itself hold '='.
                var split = variable.IndexOf('=', StringComparison.Ordinal);
                var markerName = split < 0 ? variable : variable[..split];
                if (AsciiEquals(name, markerName) && (split < 0 || (equals >= 0 && AsciiEqualsIgnoringCase(value, variable[(split + 1)..]))))
                    matches.Add(new(MatchKind.Variable, variable));
            }
        }
        return matches;
    }

    private static bool StartsIgnoringCase(byte[] comm, string prefix) =>
        comm.Length >= prefix.Length && AsciiEqualsIgnoringCase(comm.AsSpan(0, prefix.Length), prefix);

    /// <summary>Bytes equal to an ASCII marker's bytes, ordinally (a byte 80 or above never equals one).</summary>
    private static bool AsciiEquals(ReadOnlySpan<byte> bytes, string marker)
    {
        if (bytes.Length != marker.Length)
            return false;
        for (var i = 0; i < bytes.Length; i++)
            if (bytes[i] != marker[i])
                return false;
        return true;
    }

    /// <summary>Bytes equal to an ASCII marker's after folding 41-5a to 61-7a on both sides; same length; nothing else folded.</summary>
    private static bool AsciiEqualsIgnoringCase(ReadOnlySpan<byte> bytes, string marker)
    {
        if (bytes.Length != marker.Length)
            return false;
        for (var i = 0; i < bytes.Length; i++)
            if (Fold(bytes[i]) != Fold(marker[i]))
                return false;
        return true;
    }

    private static int Fold(int c) => c is >= 0x41 and <= 0x5a ? c + 0x20 : c;
}
