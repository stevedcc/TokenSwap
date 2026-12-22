using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace TswapCli;

/// <summary>The Unix calls <see cref="FilledFiles"/> needs beyond <see cref="BrokerNative"/>.</summary>
internal static partial class FilledFilesNative
{
    /// <summary>EEXIST (17 on Linux and macOS).</summary>
    public const int Eexist = 17;

    /// <summary>
    /// The hard-link count of <paramref name="path"/> itself (not following a symlink): <c>statx</c>
    /// on Linux (<c>stx_nlink</c> at 16), <c>lstat</c> on macOS (<c>st_nlink</c>, 16 bits at 6). Null when
    /// it can't be read.
    /// </summary>
    internal static unsafe long? LinkCount(string path)
    {
        var buffer = stackalloc byte[256];
        new Span<byte>(buffer, 256).Clear();
        try
        {
            if (OperatingSystem.IsLinux())
            {
                const int AtFdCwd = -100, AtSymlinkNoFollow = 0x100;
                const uint StatxNlink = 0x4;
                return statx(AtFdCwd, path, AtSymlinkNoFollow, StatxNlink, buffer) == 0 ? *(uint*)(buffer + 16) : null;
            }
            if (OperatingSystem.IsMacOS())
            {
                var result = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? lstat_arm64(path, buffer) : lstat_inode64(path, buffer);
                return result == 0 ? *(ushort*)(buffer + 6) : null;
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // Unknown: the caller doesn't zero.
        }
        return null;
    }

    /// <summary>
    /// Opens <paramref name="path"/> for writing only when it is a regular file with one name, never through a link:
    /// <c>O_NOFOLLOW</c> refuses a symlink, and the type and hard-link count are read from the opened descriptor
    /// (<c>statx</c> on Linux, <c>fstat</c> on macOS), so what was checked is what gets written. <c>O_NONBLOCK</c>
    /// keeps a FIFO from blocking the open. Null for anything else: a symlink, a file with a second name, another
    /// type, a missing file, an architecture whose flags aren't known, or a failed call.
    /// </summary>
    internal static unsafe SafeFileHandle? OpenSoleRegularFile(string path)
    {
        const int WriteOnly = 0x1;
        // macOS (xnu bsd/sys/fcntl.h): O_NOFOLLOW 0x100, O_NONBLOCK 0x4, O_CLOEXEC 0x1000000.
        const int MacFlags = 0x100 | 0x4 | 0x1000000;
        int? flags = OperatingSystem.IsLinux() ? TswapCore.Extract.LinuxFileFlags.OpenFlags(RuntimeInformation.ProcessArchitecture)
            : OperatingSystem.IsMacOS() ? MacFlags
            : null;
        if (flags is null)
            return null;
        SafeFileHandle? handle = null;
        try
        {
            var fd = open(path, flags.Value | WriteOnly);
            if (fd < 0)
                return null;
            handle = new SafeFileHandle(fd, ownsHandle: true);
            var buffer = stackalloc byte[256];
            new Span<byte>(buffer, 256).Clear();
            uint mode, links;
            bool read;
            if (OperatingSystem.IsLinux())
            {
                const int AtEmptyPath = 0x1000;
                const uint StatxType = 0x1, StatxNlink = 0x4;
                read = statx(fd, "", AtEmptyPath, StatxType | StatxNlink, buffer) == 0;
                links = *(uint*)(buffer + 16);
                mode = *(ushort*)(buffer + 28);
            }
            else
            {
                read = (RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? fstat_arm64(fd, buffer) : fstat_inode64(fd, buffer)) == 0;
                mode = *(ushort*)(buffer + 4);
                links = *(ushort*)(buffer + 6);
            }
            const uint TypeMask = 0xF000, Regular = 0x8000;
            if (read && (mode & TypeMask) == Regular && links == 1)
                return handle;
            handle.Dispose();
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // Unknown: the caller doesn't zero.
            handle?.Dispose();
        }
        return null;
    }

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int statx(int dirfd, string path, int flags, uint mask, byte* buffer);

    [LibraryImport("libc", EntryPoint = "fstat", SetLastError = true)]
    private static unsafe partial int fstat_arm64(int fd, byte* buffer);

    [LibraryImport("libc", EntryPoint = "fstat$INODE64", SetLastError = true)]
    private static unsafe partial int fstat_inode64(int fd, byte* buffer);

    [LibraryImport("libc", EntryPoint = "lstat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int lstat_arm64(string path, byte* buffer);

    [LibraryImport("libc", EntryPoint = "lstat$INODE64", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int lstat_inode64(string path, byte* buffer);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int mkdir(string path, uint mode);

    [LibraryImport("libc", SetLastError = true)]
    internal static partial int kill(int pid, int signal);

    [LibraryImport("libc", SetLastError = true)]
    internal static partial int getpgid(int pid);

    [LibraryImport("libc", SetLastError = true)]
    internal static partial int getpgrp();

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int open(string path, int flags);

    [LibraryImport("libc", SetLastError = true)]
    internal static partial int close(int fd);

    [LibraryImport("libc", SetLastError = true)]
    internal static partial int tcgetpgrp(int fd);

    [LibraryImport("libc", SetLastError = true)]
    internal static unsafe partial int proc_listchildpids(int ppid, int* buffer, int bufferSize);
}
