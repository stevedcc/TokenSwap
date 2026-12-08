using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using TswapCore;
using TswapCore.Broker;
using TswapCore.Extract;

namespace TswapCli;

/// <summary>
/// Brief T72b (#171), D2: the real <see cref="IExtractFileFacts"/>, over <see cref="FilledFilesNative.LinkCount"/> and
/// <see cref="BrokerNative.LStat"/> on Unix. On Windows a link is any reparse point and the type comes from the entry's
/// attributes, so a link is still named (`symlink`) and a regular file still read; the owner and mode are never asked
/// there. Brief B3a (GLM r2 M8): on Windows the link count is <c>nNumberOfLinks</c> from
/// <c>GetFileInformationByHandle</c> on a handle opened without following a reparse point, and it is asked on every OS;
/// <see cref="FileId"/> is that handle's volume serial number and file index (Unix: <c>st_dev</c> and <c>st_ino</c>).
/// </summary>
internal sealed partial class ExtractFileFacts : IExtractFileFacts
{
    public static ExtractFileFacts Instance { get; } = new();

    private static readonly UnixOwnership Ownership = new();

    public long? LinkCount(string path) =>
        OperatingSystem.IsWindows() ? WindowsInformation(path) is { } info ? info.Links : null : FilledFilesNative.LinkCount(path);

    public (ulong Volume, ulong Index)? FileId(string path)
    {
        if (OperatingSystem.IsWindows())
            return WindowsInformation(path) is { } info ? (info.Volume, info.Index) : null;
        if (OperatingSystem.IsLinux())
            return BrokerNative.Identify(path, follow: false) is { } id ? (id.Dev, id.Ino) : null;
        return MacIdentity(path);
    }

    private static unsafe (ulong Volume, ulong Index)? MacIdentity(string path)
    {
        // The 64-bit-inode struct stat: st_dev (int32) at 0, st_ino (uint64) at 8.
        var buffer = stackalloc byte[256];
        new Span<byte>(buffer, 256).Clear();
        var result = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? lstat_arm64(path, buffer) : lstat_inode64(path, buffer);
        return result == 0 ? ((ulong)*(uint*)buffer, *(ulong*)(buffer + 8)) : null;
    }

    [LibraryImport("libc", EntryPoint = "lstat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int lstat_arm64(string path, byte* buffer);

    [LibraryImport("libc", EntryPoint = "lstat$INODE64", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int lstat_inode64(string path, byte* buffer);

    private const uint FileFlagOpenReparsePoint = 0x00200000, FileFlagBackupSemantics = 0x02000000, OpenExisting = 3;
    private const uint FileShareAll = 0x7;

    /// <summary>BY_HANDLE_FILE_INFORMATION's link count, volume serial number and file index; null when it can't be read.</summary>
    private static unsafe (long Links, ulong Volume, ulong Index)? WindowsInformation(string path)
    {
        using var handle = CreateFileW(path, 0, FileShareAll, 0, OpenExisting, FileFlagOpenReparsePoint | FileFlagBackupSemantics, 0);
        if (handle.IsInvalid)
            return null;
        var info = stackalloc uint[13];
        if (!GetFileInformationByHandle(handle, info))
            return null;
        // dwFileAttributes, 3 FILETIMEs (6 dwords), dwVolumeSerialNumber, nFileSizeHigh/Low, nNumberOfLinks, nFileIndexHigh/Low.
        return (info[10], info[7], ((ulong)info[11] << 32) | info[12]);
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFileW(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetFileInformationByHandle(SafeFileHandle handle, uint* information);

    public uint? Owner(string path) => BrokerNative.LStat(path) is { Type: not BrokerNative.EntryType.Missing } s ? s.Uid : null;

    public uint EffectiveUid => Ownership.EffectiveUid;

    public UnixFileMode? Mode(string path) => BrokerNative.LStat(path) is { Type: not BrokerNative.EntryType.Missing } s ? s.Mode : null;

    public bool IsReadOnlyAttribute(string path) => (File.GetAttributes(path) & FileAttributes.ReadOnly) != 0;

    public bool IsLink(string path)
    {
        if (!OperatingSystem.IsWindows())
            return BrokerNative.LStat(path) is { Type: BrokerNative.EntryType.Symlink };
        // The entry's own attributes (a dangling link has them too: PR #521 review, MiMo r1 F8).
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
    }

    public ExtractEntryType? EntryType(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return BrokerNative.LStat(path) is not { } s ? null : s.Type switch
            {
                BrokerNative.EntryType.Missing => ExtractEntryType.Missing,
                BrokerNative.EntryType.Regular => ExtractEntryType.Regular,
                BrokerNative.EntryType.Directory => ExtractEntryType.Directory,
                BrokerNative.EntryType.Symlink => ExtractEntryType.Symlink,
                _ => ExtractEntryType.Other,
            };
        }
        FileAttributes attributes;
        try
        {
            attributes = File.GetAttributes(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return ExtractEntryType.Missing;
        }
        if ((attributes & FileAttributes.ReparsePoint) != 0)
            return ExtractEntryType.Symlink;
        if ((attributes & FileAttributes.Directory) != 0)
            return ExtractEntryType.Directory;
        return (attributes & FileAttributes.Device) != 0 ? ExtractEntryType.Other : ExtractEntryType.Regular;
    }

    public string? RealPath(string path) => OperatingSystem.IsWindows() ? Path.GetFullPath(path) : BrokerNative.RealPath(path);

    public Stream OpenRead(string path) =>
        new FileStream(path, new FileStreamOptions { Mode = FileMode.Open, Access = FileAccess.Read, Share = FileShare.Read });
}
