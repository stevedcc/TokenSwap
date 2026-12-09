using System.Runtime.InteropServices;

namespace TswapCore.Extract;

/// <summary>
/// D8: the system calls the namespace probe makes, each returning a value or an errno (0 for success). Tests set a fake
/// through <see cref="NamespaceProbe.Calls"/>.
/// </summary>
public interface INamespaceCalls
{
    /// <summary><c>pidfd_open(getpid(), 0)</c>: the descriptor, or an errno.</summary>
    (int Fd, int Errno) PidfdOpenSelf();

    /// <summary><c>ioctl(fd, request)</c>: the result (a new descriptor, or a value), or an errno.</summary>
    (int Result, int Errno) Ioctl(int fd, uint request);

    /// <summary><c>fstatfs(fd)</c>'s <c>f_type</c>, or an errno.</summary>
    (long Magic, int Errno) FsMagic(int fd);

    /// <summary>The descriptor's inode (<c>statx</c> with <c>AT_EMPTY_PATH</c>, <c>stx_ino</c>), or an errno.</summary>
    (ulong Inode, int Errno) Inode(int fd);

    void Close(int fd);
}

/// <summary>D8's outcomes.</summary>
public enum NamespaceOutcome { Proved, KernelTooOld, ForeignUser, MountUnproved, Incomplete }

/// <summary>The probe's result: the outcome and the design's reason text (null when proved).</summary>
public sealed record NamespaceResult(NamespaceOutcome Outcome)
{
    /// <summary>The user namespace is proved (the mount namespace may not be).</summary>
    public bool UserProved => Outcome is NamespaceOutcome.Proved or NamespaceOutcome.MountUnproved;

    public bool Proved => Outcome is NamespaceOutcome.Proved;

    public string? Reason => Outcome switch
    {
        NamespaceOutcome.Proved => null,
        NamespaceOutcome.KernelTooOld => NamespaceProbe.KernelReason,
        NamespaceOutcome.ForeignUser => NamespaceProbe.UserReason,
        NamespaceOutcome.MountUnproved => NamespaceProbe.MountReason,
        _ => NamespaceProbe.CatchAllReason,
    };
}

/// <summary>
/// Brief T72b (#171), D8: R5, the proof that extract runs in the system's own user and mount namespaces, from a pidfd of
/// this process (Linux 6.17 or later). Each namespace descriptor is checked in order: <c>fstatfs</c>'s magic
/// (<c>NSFS_MAGIC</c>), <c>NS_GET_NSTYPE</c>, then the inode (the initial namespaces' fixed inodes). No path, no
/// <c>uname()</c>, and no environment variable can change it. Every descriptor is closed at once.
/// </summary>
public static class NamespaceProbe
{
    public const string KernelReason = "this kernel can't prove it (Linux 6.17 or later is needed)";
    public const string UserReason = "extract isn't running in the system's own user namespace (a container, a sandbox or 'unshare')";
    public const string MountReason = "this kernel can't prove the mount namespace, or extract runs in a container (Linux 6.17 or later is needed)";
    public const string CatchAllReason = "the check couldn't be completed here (a sandbox may block it, or the kernel lacks user namespaces)";

    public const uint PidfdGetUserNamespace = 0xFF09;
    public const uint PidfdGetMountNamespace = 0xFF03;
    public const uint NsGetNsType = 0xB703;
    public const long NsfsMagic = 0x6e736673;
    public const int CloneNewUser = 0x10000000;
    public const int CloneNewNs = 0x00020000;
    public const ulong InitialUserInode = 0xEFFFFFFD;
    public const ulong InitialMountInode = 0xEFFFFFF8;
    public const int Enosys = 38;
    public const int Enotty = 25;

    /// <summary>The calls (real by default; tests set a fake in <c>StaticSeamCollection</c> and reset it in <c>finally</c>).</summary>
    internal static INamespaceCalls Calls = new RealNamespaceCalls();

#if DEBUG
    /// <summary>Brief B3c (#171), D3: the Debug switch's probe: calls that prove both namespaces. Debug builds only.</summary>
    public static void UseTestProof() => Calls = new ProvedCalls();

    private sealed class ProvedCalls : INamespaceCalls
    {
        private const int Pidfd = 10, UserFd = 11, MountFd = 12;

        public (int Fd, int Errno) PidfdOpenSelf() => (Pidfd, 0);

        public (int Result, int Errno) Ioctl(int fd, uint request) => (fd, request) switch
        {
            (Pidfd, PidfdGetUserNamespace) => (UserFd, 0),
            (Pidfd, PidfdGetMountNamespace) => (MountFd, 0),
            (UserFd, NsGetNsType) => (CloneNewUser, 0),
            (MountFd, NsGetNsType) => (CloneNewNs, 0),
            _ => (-1, Enotty),
        };

        public (long Magic, int Errno) FsMagic(int fd) => (NsfsMagic, 0);

        public (ulong Inode, int Errno) Inode(int fd) => fd == UserFd ? (InitialUserInode, 0) : (InitialMountInode, 0);

        public void Close(int fd)
        {
        }
    }
#endif

    /// <summary>Runs the probe (Linux).</summary>
    public static NamespaceResult Probe() => Probe(Calls);

    internal static NamespaceResult Probe(INamespaceCalls calls)
    {
        var (pidfd, openErrno) = calls.PidfdOpenSelf();
        if (openErrno != 0)
            return new(openErrno == Enosys ? NamespaceOutcome.KernelTooOld : NamespaceOutcome.Incomplete);
        try
        {
            var (userFd, userErrno) = calls.Ioctl(pidfd, PidfdGetUserNamespace);
            if (userErrno != 0)
                return new(userErrno == Enotty ? NamespaceOutcome.KernelTooOld : NamespaceOutcome.Incomplete);
            var user = Check(calls, userFd, CloneNewUser, InitialUserInode);
            if (user is not null)
                return new(user == false ? NamespaceOutcome.ForeignUser : NamespaceOutcome.Incomplete);

            var (mountFd, mountErrno) = calls.Ioctl(pidfd, PidfdGetMountNamespace);
            if (mountErrno != 0)
                return new(mountErrno == Enotty ? NamespaceOutcome.MountUnproved : NamespaceOutcome.Incomplete);
            var mount = Check(calls, mountFd, CloneNewNs, InitialMountInode);
            if (mount is not null)
                return new(mount == false ? NamespaceOutcome.MountUnproved : NamespaceOutcome.Incomplete);
            return new(NamespaceOutcome.Proved);
        }
        finally
        {
            calls.Close(pidfd);
        }
    }

    /// <summary>
    /// The checks on one namespace descriptor, then its close: null when all pass, false for a foreign inode, true for any
    /// other failure (the catch-all). The first failure decides.
    /// </summary>
    private static bool? Check(INamespaceCalls calls, int fd, int type, ulong inode)
    {
        try
        {
            var (magic, magicErrno) = calls.FsMagic(fd);
            if (magicErrno != 0 || magic != NsfsMagic)
                return true;
            var (nsType, typeErrno) = calls.Ioctl(fd, NsGetNsType);
            if (typeErrno != 0 || nsType != type)
                return true;
            var (ino, inoErrno) = calls.Inode(fd);
            if (inoErrno != 0)
                return true;
            return ino == inode ? null : false;
        }
        finally
        {
            calls.Close(fd);
        }
    }
}

/// <summary>The real calls (Linux x86-64 and arm64): <c>syscall(434)</c>, <c>ioctl</c>, <c>fstatfs</c>, <c>statx</c>, <c>close</c>.</summary>
internal sealed partial class RealNamespaceCalls : INamespaceCalls
{
    private const long SysPidfdOpen = 434;
    private const int AtEmptyPath = 0x1000;
    private const uint StatxIno = 0x100;

    public (int Fd, int Errno) PidfdOpenSelf()
    {
        try
        {
            var fd = syscall(SysPidfdOpen, Environment.ProcessId, 0);
            return fd < 0 ? (-1, Marshal.GetLastPInvokeError()) : ((int)fd, 0);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return (-1, NamespaceProbe.Enosys);
        }
    }

    public (int Result, int Errno) Ioctl(int fd, uint request)
    {
        // The third argument is passed as 0: ioctl is variadic, and the kernel's pidfd namespace ioctls refuse a non-zero
        // argument (EINVAL), which an unset register would be (found by NamespaceRealKernelTests on Linux 7.3).
        var result = ioctl(fd, request, 0);
        return result < 0 ? (-1, Marshal.GetLastPInvokeError()) : (result, 0);
    }

    public unsafe (long Magic, int Errno) FsMagic(int fd)
    {
        var buffer = stackalloc byte[256];
        new Span<byte>(buffer, 256).Clear();
        return fstatfs(fd, buffer) != 0 ? (0, Marshal.GetLastPInvokeError()) : (*(long*)buffer, 0);
    }

    public unsafe (ulong Inode, int Errno) Inode(int fd)
    {
        var buffer = stackalloc byte[256];
        new Span<byte>(buffer, 256).Clear();
        return statx(fd, "", AtEmptyPath, StatxIno, buffer) != 0 ? (0, Marshal.GetLastPInvokeError()) : (*(ulong*)(buffer + 32), 0);
    }

    public void Close(int fd) => close(fd);

    [LibraryImport("libc", SetLastError = true)]
    private static partial long syscall(long number, int pid, uint flags);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int ioctl(int fd, nuint request, nint argument);

    [LibraryImport("libc", SetLastError = true)]
    private static unsafe partial int fstatfs(int fd, byte* buffer);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int statx(int dirfd, string path, int flags, uint mask, byte* buffer);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int close(int fd);
}
