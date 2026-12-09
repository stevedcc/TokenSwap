using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using TswapCore;
using TswapCore.Extract;
using TswapCore.Fields;

namespace TswapCli;

/// <summary>
/// Brief B3c (#171), D5: the file facts of one location's file, pinned to the descriptor <see cref="AttachLocationRead"/>
/// opened and to the one buffer read from it. For any other path every nullable member answers null (as for a missing
/// file), <see cref="IsLink"/> and <see cref="IsReadOnlyAttribute"/> answer true and <see cref="OpenRead"/> throws, so the
/// scan finds no work tree and never opens a repository file as root. The buffer is read once.
/// </summary>
internal sealed class PinnedFileFacts(string file, byte[] buffer, AttachLocationRead.Statx stat, uint invokingUid) : IExtractFileFacts
{
    private int _opened;

    private bool Mine(string path) => string.Equals(path, file, StringComparison.Ordinal);

    public long? LinkCount(string path) => Mine(path) ? stat.Nlink : null;

    public (ulong Volume, ulong Index)? FileId(string path) => Mine(path) ? (((ulong)stat.DevMajor << 32) | stat.DevMinor, stat.Ino) : null;

    public uint? Owner(string path) => Mine(path) ? stat.Uid : null;

    /// <summary>The invoking user's uid (the file must be theirs, as extract run as them requires).</summary>
    public uint EffectiveUid => invokingUid;

    public UnixFileMode? Mode(string path) => Mine(path) ? (UnixFileMode)(stat.Mode & 0xFFF) : null;

    /// <summary>Linux has no read-only attribute (MiMo r2 minor 4).</summary>
    public bool IsReadOnlyAttribute(string path) => !Mine(path);

    public bool IsLink(string path) => !Mine(path);

    public ExtractEntryType? EntryType(string path) => Mine(path) ? ExtractEntryType.Regular : null;

    public string? RealPath(string path) => Mine(path) ? file : null;

    public Stream OpenRead(string path)
    {
        if (!Mine(path))
            throw new InvalidOperationException("Only the location's file is read.");
        if (Interlocked.Exchange(ref _opened, 1) != 0)
            throw new InvalidOperationException("The location's file is read once.");
        return new MemoryStream(buffer, writable: false);
    }

    public override string ToString() => "PinnedFileFacts";
}

/// <summary>
/// Brief B3c (#171), D5: the location's file read once, as root, through a pinned descriptor, then the one-file scan
/// (extract's own admission with <see cref="PinnedFileFacts"/>), the location's item and its suggestion conditions. Linux
/// only. Every refusal is a <see cref="TswapException"/>; no text holds the value.
/// </summary>
internal static partial class AttachLocationRead
{
    /// <summary>The <c>struct statx</c> fields D5 reads (<c>include/uapi/linux/stat.h</c>).</summary>
    internal readonly record struct Statx(uint Mask, uint Nlink, uint Uid, ushort Mode, ulong Ino, ulong Size, uint DevMajor, uint DevMinor);

    /// <summary>D5.3's syscall seam (default libc).</summary>
    internal interface ILocationCalls
    {
        string? RealPath(string path);

        /// <summary><c>statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, mask)</c>; null on failure.</summary>
        Statx? StatxPath(string path);

        /// <summary><c>open(path, flags)</c>: the fd, or -1.</summary>
        int Open(string path, int flags);

        /// <summary><c>statx(fd, "", AT_EMPTY_PATH, mask)</c>; null on failure.</summary>
        Statx? StatxFd(int fd);

        string? ReadLink(string path);

        int Read(int fd, Span<byte> into);

        void Close(int fd);
    }

    internal static ILocationCalls Calls = LibcLocationCalls.Instance;

    /// <summary>The field-value rule (a seam: no real setting shape fails it).</summary>
    internal static Func<string, string?> ValidateValue = DefaultValidateValue;

    /// <summary>Test seams: wrap the pinned facts; observe the scan's result; observe the read buffer after it is zeroed.</summary>
    internal static Func<IExtractFileFacts, IExtractFileFacts>? WrapFactsForTests;

    internal static Action<ExtractScanResult>? ResultObserverForTests;

    internal static Action<byte[]>? BufferObserverForTests;

    private static string? DefaultValidateValue(string value) => FieldRules.ValidateValue(value);

    // STATX_TYPE | STATX_MODE | STATX_NLINK | STATX_UID | STATX_INO | STATX_SIZE; AT_SYMLINK_NOFOLLOW; AT_EMPTY_PATH.
    internal const uint StatxMask = 0x1 | 0x2 | 0x4 | 0x8 | 0x100 | 0x200;
    private const int AtFdCwd = -100;
    private const int AtSymlinkNoFollow = 0x100;
    private const int AtEmptyPath = 0x1000;

    // ------------------------------------------------------------------ texts

    /// <summary>A location in a text: exempt, as D9's paths are (printable ASCII by its grammar).</summary>
    private static string Shown(string location) => OutputRedaction.Path(location).Text;

    public static string NotRealPath(string location) =>
        $"{Shown(location)}'s file isn't its own real path (a link or a moved file); nothing was read.";

    public static string NotRegular(string location) => $"{Shown(location)} isn't a regular file; nothing was opened.";

    public static string NotRead(string location, string reasonText) =>
        $"{Shown(location)}'s file isn't one extract reads ({reasonText}); its entry would never act. Nothing was recorded.";

    public static string MarkerRefusal(string location) =>
        $"{Shown(location)} holds a tswap marker: an earlier run stored this value. Take it back first (see \"Taking a stored value back\").";

    public static string CantAttach(string location, string text) => $"{Shown(location)} can't have an attach entry: {text}. Nothing was recorded.";

    // ------------------------------------------------------------------ the read

    /// <summary>What D5 hands on: the value, its targets (possibly none) and the scan's redaction. ToString prints no value.</summary>
    internal sealed record LocationRead(string Value, IReadOnlyList<SettingShapes.Target> Targets, OutputRedaction Redaction)
    {
        public override string ToString() => $"LocationRead({Targets.Count} targets)";
    }

    /// <summary>D5 steps 1-8 for <paramref name="location"/>.</summary>
    internal static LocationRead Read(string location, uint invokingUid, IExtractVault vault, string currentDirectory, Action<string> warn)
    {
        var file = location[..location.IndexOf('#')];
        var part = AttachEntry.ParseKeyPart(location[(location.IndexOf('#') + 1)..])!;
        // 1. The file is its own real path.
        if (!string.Equals(Calls.RealPath(file), file, StringComparison.Ordinal))
            throw new TswapException(NotRealPath(location));
        // 2. The type before any open: a FIFO, a device, a socket, a folder or a link is never opened.
        var before = Calls.StatxPath(file);
        if (before is not { } b || !Regular(b))
            throw new TswapException(NotRegular(location));
        // 3. The open (an unknown architecture never gets here: D1.1's ArchitectureRefusal).
        var flags = LinuxFileFlags.OpenFlags(AttachRuleChecks.Architecture())
            ?? throw new TswapException(AttachRuleChecks.ArchitectureRefusal);
        var fd = Calls.Open(file, flags);
        if (fd < 0)
            throw new TswapException(NotRegular(location));
        byte[] buffer;
        Statx pinned;
        try
        {
            // 4. The descriptor: the same regular file, and still at this path.
            if (Calls.StatxFd(fd) is not { } after || !Regular(after) || after.DevMajor != b.DevMajor || after.DevMinor != b.DevMinor
                || after.Ino != b.Ino || !string.Equals(Calls.ReadLink($"/proc/self/fd/{fd}"), file, StringComparison.Ordinal))
                throw new TswapException(NotRegular(location));
            pinned = after;
            try
            {
                buffer = ReadOnce(fd);
            }
            catch (IOException)
            {
                throw new TswapException(NotRead(location, ReportTemplates.FileReason(InputReasons.Unreadable, null)));
            }
        }
        finally
        {
            Calls.Close(fd);
        }

        ExtractScanResult? result = null;
        try
        {
            // 5-6. Extract's own admission and the one-file scan, through the pinned facts.
            IExtractFileFacts facts = new PinnedFileFacts(file, buffer, pinned, invokingUid);
            if (WrapFactsForTests is { } wrap)
                facts = wrap(facts);
            result = ExtractScan.Run(new ExtractRequest([file], currentDirectory, null, facts, warn) { Vault = vault, RealRun = false });
            ResultObserverForTests?.Invoke(result);
            var scanned = result.Files[0];
            if (scanned.Entry.Reason is { } reason)
                throw new TswapException(NotRead(location, ReportTemplates.FileReason(reason, scanned.Entry.Format)));
            // 7. The location's item, then each condition of "Suggested, exactly" but the target.
            var scalar = SettingShapes.ScalarAt(scanned, part)
                ?? throw new TswapException(CantAttach(location, ReportTemplates.LocationRefusalTexts["not-in-file"]));
            if (SettingShapes.HoldsMarker(scanned, scalar))
                throw new TswapException(MarkerRefusal(location));
            var item = result.Items.FirstOrDefault(i => ReferenceEquals(i.Scalar, scalar));
            if (SettingShapes.LocationVerdict(item, scalar, result.Items, result.Redaction, vault) is { } verdict)
                throw new TswapException(CantAttach(location, ReportTemplates.LocationRefusalTexts[verdict]));
            var value = item!.Value!;
            if (ValidateValue(value) is not null)
                throw new TswapException(CantAttach(location, ReportTemplates.LocationRefusalTexts["field-value"]));
            // 8. The targets, as Verdicts finds them (possibly none: the entry attaches once one is there).
            return new LocationRead(value, SettingShapes.AttachTargets(item, result.Items, result.Redaction, vault), result.Redaction);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            BufferObserverForTests?.Invoke(buffer);
            result?.Planned?.Dispose();
        }
    }

    private static bool Regular(Statx s) => (s.Mask & StatxMask) == StatxMask && (s.Mode & 0xF000) == 0x8000;

    /// <summary>One buffer of at most <see cref="ExtractInputs.MaxFileBytes"/> + 1 bytes (more is <c>too-large</c> at the scan).</summary>
    private static byte[] ReadOnce(int fd)
    {
        var buffer = new byte[ExtractInputs.MaxFileBytes + 1];
        var count = 0;
        try
        {
            while (count < buffer.Length)
            {
                var n = Calls.Read(fd, buffer.AsSpan(count));
                if (n < 0 && Marshal.GetLastPInvokeError() == 4)
                    continue; // EINTR
                if (n < 0)
                    throw new IOException("The location's file couldn't be read.");
                if (n == 0)
                    break;
                count += n;
            }
            return buffer[..count];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>The libc calls (Linux).</summary>
    private sealed partial class LibcLocationCalls : ILocationCalls
    {
        public static readonly LibcLocationCalls Instance = new();

        public string? RealPath(string path)
        {
            var resolved = realpath(path, 0);
            if (resolved == 0)
                return null;
            try
            {
                return Marshal.PtrToStringUTF8(resolved);
            }
            finally
            {
                free(resolved);
            }
        }

        public Statx? StatxPath(string path) => StatxOf(AtFdCwd, path, AtSymlinkNoFollow);

        public int Open(string path, int flags) => open(path, flags);

        public Statx? StatxFd(int fd) => StatxOf(fd, "", AtEmptyPath);

        private static unsafe Statx? StatxOf(int dirfd, string path, int flags)
        {
            var buffer = stackalloc byte[256];
            new Span<byte>(buffer, 256).Clear();
            if (statx(dirfd, path, flags, StatxMask, buffer) != 0)
                return null;
            // struct statx (include/uapi/linux/stat.h): stx_mask 0, stx_nlink 16, stx_uid 20, stx_mode 28 (u16), stx_ino 32,
            // stx_size 40, stx_dev_major 136, stx_dev_minor 140.
            return new Statx(*(uint*)buffer, *(uint*)(buffer + 16), *(uint*)(buffer + 20), *(ushort*)(buffer + 28),
                *(ulong*)(buffer + 32), *(ulong*)(buffer + 40), *(uint*)(buffer + 136), *(uint*)(buffer + 140));
        }

        public unsafe string? ReadLink(string path)
        {
            var buffer = new byte[4097];
            nint n;
            fixed (byte* p = buffer)
                n = readlink(path, p, (nuint)buffer.Length);
            return n < 0 || n >= buffer.Length ? null : Encoding.UTF8.GetString(buffer, 0, (int)n);
        }

        public unsafe int Read(int fd, Span<byte> into)
        {
            fixed (byte* p = into)
                return (int)read(fd, p, (nuint)into.Length);
        }

        public void Close(int fd) => close(fd);

        [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
        private static partial nint realpath(string path, nint resolved);

        [LibraryImport("libc")]
        private static partial void free(nint pointer);

        [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
        private static unsafe partial int statx(int dirfd, string path, int flags, uint mask, byte* buffer);

        [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
        private static partial int open(string path, int flags);

        [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
        private static unsafe partial nint readlink(string path, byte* buffer, nuint size);

        [LibraryImport("libc", SetLastError = true)]
        private static unsafe partial nint read(int fd, byte* buffer, nuint count);

        [LibraryImport("libc", SetLastError = true)]
        private static partial int close(int fd);
    }
}
