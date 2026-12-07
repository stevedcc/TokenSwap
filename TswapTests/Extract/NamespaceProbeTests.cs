using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>A fake <see cref="INamespaceCalls"/>: each call's answer set by the test; descriptors counted.</summary>
internal sealed class FakeNamespaceCalls : INamespaceCalls
{
    public const int Pidfd = 10, UserFd = 11, MountFd = 12;

    public int OpenErrno, UserIoctlErrno, MountIoctlErrno;
    public long UserMagic = NamespaceProbe.NsfsMagic, MountMagic = NamespaceProbe.NsfsMagic;
    public int UserMagicErrno, MountMagicErrno;
    public int UserType = NamespaceProbe.CloneNewUser, MountType = NamespaceProbe.CloneNewNs;
    public ulong UserInode = NamespaceProbe.InitialUserInode, MountInode = NamespaceProbe.InitialMountInode;
    public int UserInodeErrno, MountInodeErrno;
    public readonly HashSet<int> Open = [];
    public int Calls;

    /// <summary>A probe that proves both namespaces.</summary>
    public static FakeNamespaceCalls Proved() => new();

    /// <summary>A foreign user namespace (a container).</summary>
    public static FakeNamespaceCalls ForeignUser() => new() { UserInode = 0xF0000001 };

    public (int Fd, int Errno) PidfdOpenSelf()
    {
        Calls++;
        if (OpenErrno != 0)
            return (-1, OpenErrno);
        Open.Add(Pidfd);
        return (Pidfd, 0);
    }

    public (int Result, int Errno) Ioctl(int fd, uint request)
    {
        Calls++;
        switch (fd, request)
        {
            case (Pidfd, NamespaceProbe.PidfdGetUserNamespace):
                if (UserIoctlErrno != 0) return (-1, UserIoctlErrno);
                Open.Add(UserFd);
                return (UserFd, 0);
            case (Pidfd, NamespaceProbe.PidfdGetMountNamespace):
                if (MountIoctlErrno != 0) return (-1, MountIoctlErrno);
                Open.Add(MountFd);
                return (MountFd, 0);
            case (UserFd, NamespaceProbe.NsGetNsType):
                return (UserType, 0);
            case (MountFd, NamespaceProbe.NsGetNsType):
                return (MountType, 0);
            default:
                return (-1, 22);
        }
    }

    public (long Magic, int Errno) FsMagic(int fd) => fd == UserFd
        ? (UserMagicErrno != 0 ? (0, UserMagicErrno) : (UserMagic, 0))
        : (MountMagicErrno != 0 ? (0, MountMagicErrno) : (MountMagic, 0));

    public (ulong Inode, int Errno) Inode(int fd) => fd == UserFd
        ? (UserInodeErrno != 0 ? (0, UserInodeErrno) : (UserInode, 0))
        : (MountInodeErrno != 0 ? (0, MountInodeErrno) : (MountInode, 0));

    public void Close(int fd) => Open.Remove(fd);
}

/// <summary>Brief T72b (#171), Task 4: R5's probe (D8) over a fake.</summary>
[Collection(StaticSeamCollection.Name)]
public class NamespaceProbeTests
{
    private static NamespaceResult Probe(FakeNamespaceCalls fake)
    {
        var result = NamespaceProbe.Probe(fake);
        Assert.Empty(fake.Open);
        return result;
    }

    [Fact]
    public void BothRight_Proved()
    {
        var r = Probe(FakeNamespaceCalls.Proved());
        Assert.True(r.Proved);
        Assert.Null(r.Reason);
    }

    [Fact]
    public void ForeignUser() => Assert.Equal(NamespaceProbe.UserReason, Probe(new() { UserInode = 0xF0000001 }).Reason);

    [Fact]
    public void ForeignMount()
    {
        var r = Probe(new() { MountInode = 0xF0000002 });
        Assert.Equal(NamespaceProbe.MountReason, r.Reason);
        Assert.True(r.UserProved);
    }

    [Fact]
    public void MountIoctlEnotty_IsTheMountReason() => Assert.Equal(NamespaceProbe.MountReason, Probe(new() { MountIoctlErrno = 25 }).Reason);

    [Fact]
    public void MountIoctlEperm_IsTheCatchAll() => Assert.Equal(NamespaceProbe.CatchAllReason, Probe(new() { MountIoctlErrno = 1 }).Reason);

    [Fact]
    public void Enosys_AndUserEnotty_AreTheKernelReason()
    {
        Assert.Equal(NamespaceProbe.KernelReason, Probe(new() { OpenErrno = 38 }).Reason);
        Assert.Equal(NamespaceProbe.KernelReason, Probe(new() { UserIoctlErrno = 25 }).Reason);
    }

    [Theory]
    [InlineData(95)] // EOPNOTSUPP
    [InlineData(13)] // EACCES
    [InlineData(1)]  // EPERM
    [InlineData(22)] // EINVAL
    [InlineData(3)]  // ESRCH
    public void OtherUserIoctlErrnos_AreTheCatchAll(int errno) =>
        Assert.Equal(NamespaceProbe.CatchAllReason, Probe(new() { UserIoctlErrno = errno }).Reason);

    [Fact]
    public void FailedChecks_AreTheCatchAll()
    {
        Assert.Equal(NamespaceProbe.CatchAllReason, Probe(new() { UserMagicErrno = 5 }).Reason);
        Assert.Equal(NamespaceProbe.CatchAllReason, Probe(new() { UserInodeErrno = 5 }).Reason);
        Assert.Equal(NamespaceProbe.CatchAllReason, Probe(new() { UserMagic = 0x9fa0 }).Reason);
        Assert.Equal(NamespaceProbe.CatchAllReason, Probe(new() { UserType = 0x00020000 }).Reason);
        Assert.Equal(NamespaceProbe.CatchAllReason, Probe(new() { MountMagicErrno = 5 }).Reason);
        Assert.Equal(NamespaceProbe.CatchAllReason, Probe(new() { MountInodeErrno = 5 }).Reason);
    }

    [Fact]
    public void Magic_IsCheckedBeforeTheInode() =>
        Assert.Equal(NamespaceProbe.CatchAllReason, Probe(new() { UserMagic = 0x9fa0, UserInode = 0xF0000001 }).Reason);

    [Fact]
    public void EveryDescriptorOpened_IsClosed()
    {
        foreach (var fake in new FakeNamespaceCalls[] { new(), new() { UserInode = 1 }, new() { MountMagic = 1 }, new() { MountIoctlErrno = 1 } })
        {
            NamespaceProbe.Probe(fake);
            Assert.Empty(fake.Open);
        }
    }

    [Fact]
    public void TheWhole64BitInode_IsCompared() =>
        Assert.Equal(NamespaceProbe.UserReason, Probe(new() { UserInode = 0x1EFFFFFFD }).Reason);
}
