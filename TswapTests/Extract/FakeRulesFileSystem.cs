using System.Text;
using TswapCore.Extract;

namespace TswapTests.Extract;

/// <summary>
/// An in-memory <see cref="IRulesFileSystem"/> for D9's tests: a tree of entries (by default <c>/</c>, <c>/etc</c> and
/// <c>/etc/tswap</c>, root's 0755 folders), symbolic links resolved by <see cref="RealPath"/>, and every path asked about
/// recorded, so a test can assert the rules path was never touched.
/// </summary>
internal sealed class FakeRulesFileSystem : IRulesFileSystem
{
    public const string RulesPath = "/etc/tswap/detection-rules.json";
    private const UnixFileMode Folder = (UnixFileMode)0x1ED; // 0755
    private const UnixFileMode File = (UnixFileMode)0x1A4;   // 0644

    public readonly Dictionary<string, RulesStat> Entries = new(StringComparer.Ordinal)
    {
        ["/"] = new(ExtractEntryType.Directory, Folder, 0),
        ["/etc"] = new(ExtractEntryType.Directory, Folder, 0),
        ["/etc/tswap"] = new(ExtractEntryType.Directory, Folder, 0),
    };

    public readonly Dictionary<string, byte[]> Contents = new(StringComparer.Ordinal);

    /// <summary>Folder or file links: a path prefix and what it resolves to.</summary>
    public readonly Dictionary<string, string> Links = new(StringComparer.Ordinal);

    public readonly List<string> Asked = [];

    /// <summary>The write calls in order, as "op path".</summary>
    public readonly List<string> Ops = [];

    /// <summary>When set, <see cref="RealPath"/> fails with this errno.</summary>
    public int? RealPathErrno;

    /// <summary>When set, <see cref="OpenNoFollow"/> fails with this errno.</summary>
    public int? OpenErrno;

    /// <summary>False plays a platform whose open flags tswap doesn't know.</summary>
    public bool CanOpen = true;

    public bool CanOpenNoFollow => CanOpen;

    /// <summary>When set, a read fails.</summary>
    public bool ReadFails;

    /// <summary>When set, the descriptor reports this instead of the entry's own facts.</summary>
    public RulesStat? OpenedStat;

    public FakeRulesFileSystem WithFile(string json, string path = RulesPath, uint uid = 0, UnixFileMode mode = File)
    {
        Entries[path] = new(ExtractEntryType.Regular, mode, uid);
        Contents[path] = Encoding.UTF8.GetBytes(json);
        return this;
    }

    public string? RealPath(string path, out int errno)
    {
        Asked.Add(path);
        if (RealPathErrno is { } e)
        {
            errno = e;
            return null;
        }
        var resolved = path;
        foreach (var (from, to) in Links)
            if (resolved == from || resolved.StartsWith(from + "/", StringComparison.Ordinal))
                resolved = to + resolved[from.Length..];
        errno = Entries.ContainsKey(resolved) ? 0 : 2;
        return errno == 0 ? resolved : null;
    }

    public RulesStat? LStat(string path)
    {
        Asked.Add(path);
        if (Links.ContainsKey(path))
            return new(ExtractEntryType.Symlink, (UnixFileMode)0x1FF, 0);
        return Entries.TryGetValue(path, out var stat) ? stat : new(ExtractEntryType.Missing, UnixFileMode.None, 0);
    }

    public IRulesFile? OpenNoFollow(string path, out int errno)
    {
        Asked.Add(path);
        if (OpenErrno is { } e)
        {
            errno = e;
            return null;
        }
        var real = RealPath(path, out errno);
        if (real is null || !Entries.TryGetValue(real, out var stat))
        {
            errno = 2;
            return null;
        }
        errno = 0;
        return new Opened(OpenedStat ?? stat, ReadFails ? null : Contents.GetValueOrDefault(real) ?? []);
    }

    private sealed class Opened(RulesStat stat, byte[]? bytes) : IRulesFile
    {
        public RulesStat Stat => stat;
        public byte[]? Read(int max) => bytes is null ? null : bytes.Take(max).ToArray();
        public void Dispose() { }
    }

    public int MakeDirectory(string path, UnixFileMode mode)
    {
        Asked.Add(path);
        Entries[path] = new(ExtractEntryType.Directory, mode, 0);
        return 0;
    }

    public int Chmod(string path, UnixFileMode mode)
    {
        Asked.Add(path);
        Ops.Add("chmod " + path);
        Entries[path] = Entries[path] with { Mode = mode };
        return 0;
    }

    public IDisposable? TryLock(string path, out bool heldElsewhere)
    {
        Asked.Add(path);
        heldElsewhere = false;
        Entries.TryAdd(path, new(ExtractEntryType.Regular, UnixFileMode.UserRead | UnixFileMode.UserWrite, 0));
        return new Nothing();
    }

    private sealed class Nothing : IDisposable
    {
        public void Dispose() { }
    }

    public IReadOnlyList<string> ListNames(string folder)
    {
        Asked.Add(folder);
        // POSIX: the fake's paths are '/'-separated on every host (GLM r3 M-3: Path.GetDirectoryName gives '\' on Windows).
        return Entries.Keys.Where(k => k.LastIndexOf('/') is var i and > 0 && k[..i] == folder).Select(k => k[(k.LastIndexOf('/') + 1)..]).ToList();
    }

    public void Delete(string path)
    {
        Asked.Add(path);
        Entries.Remove(path);
        Contents.Remove(path);
    }

    public void CreateExclusive(string path, byte[] bytes)
    {
        Asked.Add(path);
        Ops.Add("create " + path);
        Entries[path] = new(ExtractEntryType.Regular, UnixFileMode.UserRead | UnixFileMode.UserWrite, 0);
        Contents[path] = bytes;
    }

    public void FsyncFile(string path)
    {
        Asked.Add(path);
        Ops.Add("fsync " + path);
    }

    public void Rename(string from, string to)
    {
        Asked.Add(from);
        Ops.Add("rename " + from);
        Entries[to] = Entries[from];
        Contents[to] = Contents[from];
        Entries.Remove(from);
        Contents.Remove(from);
    }

    public void FsyncFolder(string folder) => Asked.Add(folder);
}
