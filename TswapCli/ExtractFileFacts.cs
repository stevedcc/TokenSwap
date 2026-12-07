using TswapCore;
using TswapCore.Broker;
using TswapCore.Extract;

namespace TswapCli;

/// <summary>
/// Brief T72b (#171), D2: the real <see cref="IExtractFileFacts"/>, over <see cref="FilledFilesNative.LinkCount"/> and
/// <see cref="BrokerNative.LStat"/> on Unix. On Windows (where both return null) a link is any reparse point and the
/// type comes from the entry's attributes, so a link is still named (`symlink`) and a regular file still read; the
/// link count, owner and mode are never asked there (D2's Unix rows follow the real OS).
/// </summary>
internal sealed class ExtractFileFacts : IExtractFileFacts
{
    public static ExtractFileFacts Instance { get; } = new();

    private static readonly UnixOwnership Ownership = new();

    public long? LinkCount(string path) => FilledFilesNative.LinkCount(path);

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
