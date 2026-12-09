using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Agent;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// A machine, a real temp rules folder (<c>&lt;root&gt;/etc/tswap</c>, the test's uid trusted, the walk stopping at the root)
/// and a proved probe, for the <c>extract rule</c> commands.
/// </summary>
internal sealed class RuleFixture : IDisposable
{
    public readonly FleetMachine Machine = new("rule");
    public readonly string Root;
    public readonly string Folder;
    public readonly string RealFolder;
    public readonly string RulesPath;
    public readonly string LockPath;
    public FakeNamespaceCalls Calls = FakeNamespaceCalls.Proved();
    public IRulesFileSystem FileSystem = DetectionRulesFile.Default().FileSystem;
    public ProcessHardening.Platform Platform = ProcessHardening.Platform.Linux;

    /// <param name="etcIsALink">
    /// <c>&lt;root&gt;/etc</c> is a symbolic link to <c>&lt;root&gt;/private/etc</c>, as macOS's <c>/etc</c> is
    /// (PR #521 review r3, GLM I-1); <see cref="RealFolder"/> is then where the files really are.
    /// </param>
    public RuleFixture(bool etcIsALink = false)
    {
        Root = ExtractFileFacts.Instance.RealPath(Directory.CreateTempSubdirectory("tswap-rule-").FullName)!;
        if (etcIsALink)
        {
            Directory.CreateDirectory(Path.Combine(Root, "private", "etc"));
            Directory.CreateSymbolicLink(Path.Combine(Root, "etc"), Path.Combine(Root, "private", "etc"));
        }
        else
        {
            Directory.CreateDirectory(Path.Combine(Root, "etc"));
        }
        RealFolder = Path.Combine(Root, etcIsALink ? "private/etc" : "etc", "tswap");
        Folder = Path.Combine(Root, "etc", "tswap");
        RulesPath = Path.Combine(Folder, "detection-rules.json");
        LockPath = RulesPath + ".lock";
    }

    public RulesLocation Location() =>
        new(RulesPath, FileSystem, Platform, new HashSet<uint> { 0, new UnixOwnership().EffectiveUid }, Root);

    public void WriteRules(string json)
    {
        Directory.CreateDirectory(Folder);
        File.WriteAllText(RulesPath, json);
        File.SetUnixFileMode(RulesPath, (UnixFileMode)0x1A4);
    }

    /// <summary>Every file under the root and in the machine's folder, with its bytes.</summary>
    public Dictionary<string, string> Snapshot() =>
        new[] { Root, Machine.Dir }.SelectMany(d => Directory.EnumerateFiles(d, "*", SearchOption.AllDirectories))
            .Where(f => !f.EndsWith(".lock", StringComparison.Ordinal))
            .ToDictionary(f => f, f => Convert.ToHexString(File.ReadAllBytes(f)));

    public (int Exit, string Out, string Err) Run(params string[] args)
    {
        using var _ = new RulesSeams(Location(), Calls);
        return ExtractTestText.Run(Machine, ["extract", "rule", .. args]);
    }

    /// <summary>Runs through <see cref="CommandRegistry.Dispatch"/> and returns the exception it throws (null for none).</summary>
    public (TswapException? Error, string Out, string Err) Dispatch(params string[] args)
    {
        using var _ = new RulesSeams(Location(), Calls);
        string[] full = ["extract", "rule", .. args];
        var console = new FakeConsole("");
        try
        {
            CommandRegistry.Dispatch(Machine.Context(console, full), full);
            return (null, console.OutText, console.ErrorText);
        }
        catch (TswapException ex)
        {
            return (ex, console.OutText, console.ErrorText);
        }
    }

    /// <summary>A message with every path under the root written <c>&lt;x&gt;</c>.</summary>
    public string Normalise(string message) => Regex.Replace(message, Regex.Escape(Root) + @"[^\s':]*", "<x>");

    public void Dispose()
    {
        Machine.Dispose();
        foreach (var dir in Directory.EnumerateDirectories(Root, "*", SearchOption.AllDirectories))
            File.SetUnixFileMode(dir, (UnixFileMode)0x1C0);
        Directory.Delete(Root, true);
    }
}

/// <summary>The real file system with single calls replaced (PR #521 review, MiMo r1 F5: the write's failure texts).</summary>
internal sealed class Faulty(IRulesFileSystem inner) : IRulesFileSystem
{
    public Func<string, RulesStat?, RulesStat?> LStatOverride = (_, s) => s;
    public Func<string, int, int> MkdirOverride = (_, e) => e;
    public Func<string, int, int> ChmodOverride = (_, e) => e;
    public bool LockFails, WriteFails, RenameFails, UnknownFlags;
    public bool CanOpenNoFollow => !UnknownFlags && inner.CanOpenNoFollow;
    public int? RealPathErrno, OpenErrno;
    public bool ReadFails;
    public string? RealPath(string path, out int errno)
    {
        if (RealPathErrno is { } e) { errno = e; return null; }
        return inner.RealPath(path, out errno);
    }
    public RulesStat? LStat(string path) => LStatOverride(path, inner.LStat(path));
    public IRulesFile? OpenNoFollow(string path, out int errno)
    {
        if (OpenErrno is { } e) { errno = e; return null; }
        var file = inner.OpenNoFollow(path, out errno);
        return file is null || !ReadFails ? file : new Unreadable(file);
    }
    private sealed class Unreadable(IRulesFile inner) : IRulesFile
    {
        public RulesStat Stat => inner.Stat;
        public byte[]? Read(int max) => null;
        public void Dispose() => inner.Dispose();
    }
    /// <summary>Whether the real mkdir runs before the override's errno (the EEXIST row); otherwise nothing is made.</summary>
    public bool MkdirRuns = true;
    public int MakeDirectory(string path, UnixFileMode mode)
    {
        var errno = MkdirRuns ? inner.MakeDirectory(path, mode) : 0;
        return MkdirOverride(path, errno);
    }
    public int Chmod(string path, UnixFileMode mode) => ChmodOverride(path, inner.Chmod(path, mode));
    public IDisposable? TryLock(string path, out bool heldElsewhere)
    {
        heldElsewhere = false;
        return LockFails ? null : inner.TryLock(path, out heldElsewhere);
    }
    public IReadOnlyList<string> ListNames(string folder) => inner.ListNames(folder);
    public void Delete(string path) => inner.Delete(path);
    public void CreateExclusive(string path, byte[] bytes)
    {
        if (WriteFails) throw new IOException("no space");
        inner.CreateExclusive(path, bytes);
    }
    public void FsyncFile(string path) => inner.FsyncFile(path);
    public void Rename(string from, string to)
    {
        if (RenameFails) throw new IOException("rename failed");
        inner.Rename(from, to);
    }
    public void FsyncFolder(string folder) => inner.FsyncFolder(folder);

    /// <summary>A file system that fails the rename.</summary>
    public static Faulty FailingRename(IRulesFileSystem inner) => new(inner) { RenameFails = true };

    /// <summary>A file system whose mkdir finds the folder made by a concurrent run (EEXIST).</summary>
    public static Faulty ConcurrentMkdir(IRulesFileSystem inner) => new(inner) { MkdirOverride = (_, _) => 17 };
}

/// <summary>Brief T72b (#171), Task 5: <c>extract rule list|add|remove</c> (D9).</summary>
[Collection(StaticSeamCollection.Name)]
public class ExtractRuleCommandTests
{
    private const string Mac = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// <summary>One refusal of a <c>rule</c> command: its arguments, the set-up, and its <c>ExceptionLines</c> template.</summary>
    internal sealed record ExceptionRow(string Name, string[] Args, Action<RuleFixture>? Setup, string Template, bool NeedsUnprivileged = false);

    private const string Usage =
        "Usage: tswap extract rule list | sudo tswap extract rule <add|remove> <key-word|value-prefix|exclude-key|exclude-path> <text> | " +
        "sudo tswap extract rule remove attach-setting <location> | sudo tswap extract rule add attach-setting <location> | " +
        "sudo tswap extract rule move attach-setting <old location> <new location>\n" + ExtractCommand.HelpSentence;

    // Brief B3c (#171): declared before ExceptionRowList, which reads it during static initialisation.
    private static readonly string[] AttachAdd = ["add", "attach-setting", "/srv/a.yaml#token_url@1"];
    private const string L1 = "/srv/a/a.yaml#token_url@1", L2 = "/srv/b/a.yaml#token_url@1";
    private static readonly string[] AttachMove = ["move", "attach-setting", L1, L2];

    /// <summary>Every refusal the <c>rule</c> commands throw; Task 8's drift test replays them.</summary>
    internal static readonly IReadOnlyList<ExceptionRow> ExceptionRowList =
    [
        new("usage-unknown", ["bogus"], null, Usage),
        new("usage-list-extra", ["list", "x"], null, Usage),
        new("usage-missing-text", ["add", "key-word"], null, Usage),
        new("usage-kind", ["add", "nonsense", "x"], null, Usage),
        new("usage-remove-attach", ["remove", "attach-setting"], null, Usage),
        new("windows", ["add", "key-word", "zz"], f => f.Platform = ProcessHardening.Platform.Windows, ExtractCommand.WindowsRefusal),
        new("r5-foreign", ["list"], f => f.Calls = FakeNamespaceCalls.ForeignUser(), ExtractCommand.ForeignNamespaceRefusal),
        new("r5-kernel", ["add", "key-word", "zz"], f => f.Calls = new FakeNamespaceCalls { OpenErrno = 38 }, ExtractCommand.KernelRefusal),
        new("requires", ["add", "key-word", "zz"], f => f.Machine.Sudo = false,
            "The 'extract rule add' command requires sudo.\nRun: sudo tswap extract rule add ...", NeedsUnprivileged: true),
        new("invalid-key-word", ["add", "key-word", "Upper"], null, "A key-word " + DetectionRulesFile.WordsRule),
        new("invalid-value-prefix", ["add", "value-prefix", "ab"], null, "A value-prefix " + DetectionRulesFile.PrefixRule),
        new("invalid-exclude-key", ["remove", "exclude-key", "a b c"], null, "A exclude-key " + DetectionRulesFile.WordsRule),
        new("invalid-exclude-path", ["add", "exclude-path", "/abs"], null, "A exclude-path " + DetectionRulesFile.PathRule),
        new("invalid-empty", ["add", "key-word", ""], null, "The key-word is empty."),
        new("invalid-location", ["remove", "attach-setting", "nope"], null, "The location isn't valid: it has a location without '#'."),
        new("folder", ["add", "key-word", "zz"], f =>
        {
            Directory.CreateDirectory(f.Folder);
            File.SetUnixFileMode(f.Folder, (UnixFileMode)0x1FD);
        }, DetectionRulesFile.Refusal("<x> is writable by its group or others")),
        new("lock", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            File.WriteAllText(f.LockPath, "");
            File.SetUnixFileMode(f.LockPath, (UnixFileMode)0x1A4);
        }, DetectionRulesFile.Refusal("<x> isn't root's 0600 regular file")),
        new("current-invalid", ["add", "key-word", "zz"], f => f.WriteRules("[]"),
            DetectionRulesFile.Refusal("<x>: the top level must be a JSON object")),
        new("current-untrusted", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            File.SetUnixFileMode(f.RulesPath, (UnixFileMode)0x1B6);
        }, DetectionRulesFile.Refusal("<x> is writable by its group or others")),
        new("rename", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            f.FileSystem = Faulty.FailingRename(f.FileSystem);
        }, DetectionRulesFile.Refusal("the new detection-rules.json couldn't be renamed into place")),
        new("folder-unchecked", ["add", "key-word", "zz"], f => f.FileSystem = new Faulty(f.FileSystem)
            { LStatOverride = (p, st) => p == f.Folder ? null : st }, DetectionRulesFile.Refusal("<x> can't be checked")),
        new("mkdir", ["add", "key-word", "zz"], f => f.FileSystem = new Faulty(f.FileSystem) { MkdirOverride = (_, _) => 13, MkdirRuns = false },
            DetectionRulesFile.Refusal("<x> can't be made")),
        new("chmod-folder", ["add", "key-word", "zz"], f => f.FileSystem = new Faulty(f.FileSystem)
            { ChmodOverride = (p, e) => p == f.Folder ? 1 : e }, DetectionRulesFile.Refusal("<x> can't be made 0755")),
        new("lock-failed", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            f.FileSystem = new Faulty(f.FileSystem) { LockFails = true };
        }, DetectionRulesFile.Refusal("<x> can't be locked")),
        new("write", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            f.FileSystem = new Faulty(f.FileSystem) { WriteFails = true };
        }, DetectionRulesFile.Refusal("<x> can't be written")),
        new("chmod-temporary", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            f.FileSystem = new Faulty(f.FileSystem) { ChmodOverride = (p, e) => p.EndsWith(".tmp", StringComparison.Ordinal) ? 1 : e };
        }, DetectionRulesFile.Refusal("<x> can't be made 0644")),
        // PR #521 review r2 (GLM M-3): the trust checks' phrases, through `rule add`.
        new("folder-link", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            f.FileSystem = new Faulty(f.FileSystem) { LStatOverride = (p, st) => p == f.Folder ? st! with { Type = ExtractEntryType.Symlink } : st };
        }, DetectionRulesFile.Refusal("<x> is a symbolic link")),
        new("folder-owner", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            f.FileSystem = new Faulty(f.FileSystem) { LStatOverride = (p, st) => p == f.Folder ? st! with { Uid = 4242 } : st };
        }, DetectionRulesFile.Refusal("<x> is not owned by root")),
        new("current-not-regular", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            f.FileSystem = new Faulty(f.FileSystem) { OpenErrno = OperatingSystem.IsMacOS() ? 62 : 40 };
        }, DetectionRulesFile.Refusal("<x> isn't a regular file")),
        new("current-unopenable", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            f.FileSystem = new Faulty(f.FileSystem) { OpenErrno = 13 };
        }, DetectionRulesFile.Refusal("<x> can't be opened")),
        new("current-unreadable", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            f.FileSystem = new Faulty(f.FileSystem) { ReadFails = true };
        }, DetectionRulesFile.Refusal("<x> can't be read")),
        new("current-unresolved", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            f.FileSystem = new Faulty(f.FileSystem) { RealPathErrno = 13 };
        }, DetectionRulesFile.Refusal("<x> can't be resolved")),
        new("unknown-flags", ["add", "key-word", "zz"], f => f.FileSystem = new Faulty(f.FileSystem) { UnknownFlags = true },
            DetectionRulesFile.Refusal("<x> " + DetectionRulesFile.UnknownFlagsPhrase)),
        new("busy", ["add", "key-word", "zz"], f =>
        {
            f.WriteRules("{}");
            Held = UnixLockFile.TryTake(f.LockPath, out _);
        }, DetectionRulesFile.BusyText),
        // Brief B3c (#171), D1: rule add attach-setting's refusals before the vault opens (input only; each check a seam).
        new("attach-macos", AttachAdd, f => Attach(f, ProcessHardening.Platform.MacOs), AttachRuleChecks.MacOsRefusal),
        new("attach-incomplete", AttachAdd, f => Attach(f, calls: new FakeNamespaceCalls { OpenErrno = 1 }), AttachRuleChecks.IncompleteRefusal),
        new("attach-mount", AttachAdd, f => Attach(f, calls: new FakeNamespaceCalls { MountInode = 0xF0000002 }), AttachRuleChecks.MountRefusal),
        new("attach-sudo-user", AttachAdd, f => Attach(f, then: () => AttachRuleChecks.SudoEscalated = _ => false), AttachRuleChecks.SudoUserRefusal),
        new("attach-invoking", AttachAdd, f => Attach(f, then: () => AttachRuleChecks.InvokingUid = _ => null), AttachRuleChecks.NoInvokingUserRefusal),
        new("attach-tiocsti", AttachAdd, f => Attach(f, then: () => AttachRuleChecks.LegacyTiocsti = () => [0x31, 0x0a]), AttachRuleChecks.TiocstiRefusal),
        new("attach-terminal", AttachAdd, f => Attach(f, then: () => AttachRuleChecks.Terminal = _ => null), AttachRuleChecks.NoTerminalRefusal),
        new("attach-foreground", AttachAdd, f => Attach(f, foreground: false), AttachRuleChecks.ForegroundRefusal),
        new("attach-multiplexer", AttachAdd, f => Attach(f, then: () => AttachRuleChecks.Processes =
            FakeProcessTable.Clean().With(900, 1, environ: "TMUX=x\0")), AttachRuleChecks.MultiplexerRefusal),
        new("attach-chain", AttachAdd, f => Attach(f, then: () => AttachRuleChecks.Processes =
            FakeProcessTable.Clean().With(900, 1, environ: null)), AttachRuleChecks.ChainUnreadableRefusal),
        new("attach-architecture", AttachAdd, f => Attach(f, then: () => AttachRuleChecks.Architecture = () => Architecture.Wasm),
            AttachRuleChecks.ArchitectureRefusal),
        // Brief B3c (#171), D7: rule move's refusals before the vault opens.
        new("attach-move-same", ["move", "attach-setting", L1, L1], f => Attach(f), AttachRuleChecks.MoveSameRefusal),
        new("attach-move-no-old", AttachMove, f =>
        {
            Attach(f);
            f.WriteRules("{}");
        }, L1 + " has no attach entry; nothing was recorded."),
        new("attach-move-new-taken", AttachMove, f =>
        {
            Attach(f);
            f.WriteRules($$"""{"attach_settings": [{"id": "0123456789abcdef", "location": "{{L1}}", "value_mac": "{{Mac}}"},""" +
                $$"""{"id": "fedcba9876543210", "location": "{{L2}}", "value_mac": "{{Mac}}"}]}""");
        }, L2 + " has an attach entry already; remove it first or use rule add there. Nothing was recorded."),
        new("requires-move", AttachMove, f =>
        {
            Attach(f);
            f.Machine.Sudo = false;
        }, "The 'extract rule move' command requires sudo.\nRun: sudo tswap extract rule move ...", NeedsUnprivileged: true),
        new("attach-rules-untrusted", AttachAdd, f =>
        {
            Attach(f);
            f.WriteRules("{}");
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(f.RulesPath, (UnixFileMode)0x1B6);
        }, DetectionRulesFile.Refusal("<x> is writable by its group or others")),
    ];

    /// <summary>
    /// Brief B3c (#171): every check of rule add|move attach-setting passing, inside a <see cref="AttachRuleChecks.Scope"/>
    /// held in <see cref="Held"/> (both tests dispose it), then <paramref name="then"/>; the location read throws on any call.
    /// </summary>
    internal static void Attach(RuleFixture f, ProcessHardening.Platform platform = ProcessHardening.Platform.Linux,
        FakeNamespaceCalls? calls = null, bool foreground = true, Action? then = null)
    {
        Held = AttachRuleChecks.Scope();
        f.Platform = platform;
        if (calls is not null)
            f.Calls = calls;
        var terminal = new FakeTerminal { Session = 900, Foreground = foreground };
        AttachRuleChecks.SudoEscalated = _ => true;
        AttachRuleChecks.InvokingUid = _ => 1000;
        AttachRuleChecks.LegacyTiocsti = () => [0x30, 0x0a];
        AttachRuleChecks.Processes = FakeProcessTable.Clean();
        AttachRuleChecks.Architecture = () => Architecture.X64;
        AttachRuleChecks.Terminal = _ => terminal;
        AttachLocationRead.Calls = new NoLocationCalls();
        then?.Invoke();
    }

    /// <summary>Brief B3c (GLM r4 M11): a location read that throws on any call, so "no location read" is proved by a row passing.</summary>
    private sealed class NoLocationCalls : AttachLocationRead.ILocationCalls
    {
        private static Exception Read() => new InvalidOperationException("the location was read");
        public string? RealPath(string path) => throw Read();
        public AttachLocationRead.Statx? StatxPath(string path) => throw Read();
        public int Open(string path, int flags) => throw Read();
        public AttachLocationRead.Statx? StatxFd(int fd) => throw Read();
        public string? ReadLink(string path) => throw Read();
        public int Read(int fd, Span<byte> into) => throw Read();
        public void Close(int fd) => throw Read();
    }

    /// <summary>A lock a row holds for its run (the busy row), released after it; from B3c also a row's seam scope.</summary>
    internal static IDisposable? Held;

    public static TheoryData<string> ExceptionRows() => new(ExceptionRowList.Select(r => r.Name));

    [UnixTheory]
    [MemberData(nameof(ExceptionRows))]
    public void Refusal_IsExact_AndChangesNothing(string name)
    {
        var row = ExceptionRowList.Single(r => r.Name == name);
        if (row.NeedsUnprivileged && Environment.IsPrivilegedProcess)
            return;
        using var f = new RuleFixture();
        try
        {
            row.Setup?.Invoke(f);
            var before = f.Snapshot();
            var (error, stdout, _) = f.Dispatch(row.Args);
            Assert.NotNull(error);
            Assert.Equal(1, error.ExitCode);
            Assert.Equal(row.Template, f.Normalise(error.Message));
            Assert.Equal("", stdout);
            Assert.Equal(before, f.Snapshot());
            Assert.Empty(Directory.Exists(f.Folder) ? Directory.GetFiles(f.Folder, "*.tmp") : []);
        }
        finally
        {
            Held?.Dispose();
            Held = null;
        }
    }

    // ---------------------------------------------------------------- the write

    private const UnixFileMode Mode0644 = (UnixFileMode)0x1A4;
    private const UnixFileMode Mode0755 = (UnixFileMode)0x1ED;
    private const UnixFileMode Mode0600 = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    [UnixTheory]
    [InlineData("key-word", "zz", "key_words")]
    [InlineData("value-prefix", "acme_", "value_prefixes")]
    [InlineData("exclude-key", "legacy token", "exclude_keys")]
    [InlineData("exclude-path", "vendor/**", "exclude_paths")]
    public void EachKind_AddedAndRemoved(string kind, string text, string list)
    {
        using var f = new RuleFixture();
        var add = f.Run("add", kind, text);
        Assert.True(add.Exit == 0, add.Err);
        Assert.Equal($"Added '{text}' to {list} in {f.RulesPath}.\n", add.Out);
        using (var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(f.RulesPath)))
        {
            Assert.Equal(DetectionRulesFile.Lists, doc.RootElement.EnumerateObject().Select(p => p.Name));
            Assert.Equal([text], doc.RootElement.GetProperty(list).EnumerateArray().Select(e => e.GetString()));
        }
        Assert.Equal(Mode0644, File.GetUnixFileMode(f.RulesPath));
        Assert.Equal(Mode0755, File.GetUnixFileMode(f.Folder));
        Assert.Equal(Mode0600, File.GetUnixFileMode(f.LockPath));

        var remove = f.Run("remove", kind, text);
        Assert.Equal($"Removed '{text}' from {list} in {f.RulesPath}.\n", remove.Out);
        using var after = System.Text.Json.JsonDocument.Parse(File.ReadAllText(f.RulesPath));
        Assert.Empty(after.RootElement.GetProperty(list).EnumerateArray());
    }

    [UnixFact]
    public void Modes_HoldUnderUmask077()
    {
        using var f = new RuleFixture();
        var old = umask(0x3F);
        try
        {
            Assert.Equal(0, f.Run("add", "key-word", "zz").Exit);
        }
        finally
        {
            umask(old);
        }
        Assert.Equal(Mode0644, File.GetUnixFileMode(f.RulesPath));
        Assert.Equal(Mode0755, File.GetUnixFileMode(f.Folder));
        Assert.Equal(Mode0600, File.GetUnixFileMode(f.LockPath));
    }

    [UnixFact]
    public void ALinkedEtc_IsResolvedBeforeTheChecks_AndWritten()
    {
        // PR #521 review r3 (GLM I-1): macOS's /etc is a link to /private/etc; the read side resolves it, and so must the
        // write, which refused "<x> is a symbolic link" after making the folder.
        using var f = new RuleFixture(etcIsALink: true);
        var add = f.Run("add", "key-word", "zz");
        Assert.True(add.Exit == 0, add.Err);
        var file = Path.Combine(f.RealFolder, "detection-rules.json");
        Assert.Equal(Mode0644, File.GetUnixFileMode(file));
        Assert.Equal(Mode0755, File.GetUnixFileMode(f.RealFolder));
        Assert.Equal(Mode0600, File.GetUnixFileMode(file + ".lock"));
        Assert.Contains("  key_words: zz", f.Run("list").Out);
    }

    [UnixFact]
    public void AParentFailingTheChecks_RefusesBeforeAnythingIsMade()
    {
        // GLM r3 I-1: the parents are checked before the folder is made, so a refusal leaves nothing behind.
        using var f = new RuleFixture();
        File.SetUnixFileMode(Path.Combine(f.Root, "etc"), (UnixFileMode)0x1FF);
        var add = f.Run("add", "key-word", "zz");
        Assert.Equal(1, add.Exit);
        Assert.Contains("is writable by its group or others", add.Err);
        Assert.False(Directory.Exists(f.Folder), "the refusal left the rules folder behind");
    }

    [UnixFact]
    public void UnknownFlags_RuleAddRefusesBeforeMakingAnything()
    {
        // GLM r3 M-2: no folder, lock or temporary is made when the rules file couldn't be opened safely anyway.
        using var f = new RuleFixture();
        var flags = RealRulesFileSystem.FlagsForTests;
        RealRulesFileSystem.FlagsForTests = () => null;
        try
        {
            var add = f.Run("add", "key-word", "zz");
            Assert.Equal(1, add.Exit);
            Assert.Contains(DetectionRulesFile.UnknownFlagsPhrase, add.Err);
            Assert.False(Directory.Exists(f.Folder), "the refusal made the rules folder");
        }
        finally
        {
            RealRulesFileSystem.FlagsForTests = flags;
        }
    }

    [UnixFact]
    public void AFolderMadeByAConcurrentRun_GoesOn()
    {
        using var f = new RuleFixture();
        f.FileSystem = Faulty.ConcurrentMkdir(f.FileSystem);
        Assert.Equal(0, f.Run("add", "key-word", "zz").Exit);
        Assert.Equal(Mode0755, File.GetUnixFileMode(f.Folder));
    }

    [UnixFact]
    public void ARootOwned0700Folder_IsMade0755()
    {
        using var f = new RuleFixture();
        Directory.CreateDirectory(f.Folder);
        File.SetUnixFileMode(f.Folder, (UnixFileMode)0x1C0);
        Assert.Equal(0, f.Run("add", "key-word", "zz").Exit);
        Assert.Equal(Mode0755, File.GetUnixFileMode(f.Folder));
    }

    [UnixFact]
    public void AddTwice_AndRemoveMissing_AreNotes_WithNoWrite()
    {
        using var f = new RuleFixture();
        Assert.Equal(0, f.Run("add", "key-word", "zz").Exit);
        var bytes = File.ReadAllBytes(f.RulesPath);
        var twice = f.Run("add", "key-word", "zz");
        Assert.Equal((0, "'zz' is already in key_words; nothing changed.\n"), (twice.Exit, twice.Out));
        var missing = f.Run("remove", "key-word", "yy");
        Assert.Equal((0, "'yy' isn't in key_words; nothing changed.\n"), (missing.Exit, missing.Out));
        Assert.Equal(bytes, File.ReadAllBytes(f.RulesPath));
    }

    [UnixFact]
    public void AnOrphanTemporary_IsRemovedByANoOpAdd()
    {
        using var f = new RuleFixture();
        f.WriteRules("{\"key_words\": [\"zz\"]}");
        var orphan = Path.Combine(f.Folder, ".detection-rules.json.0123abcd.tmp");
        File.WriteAllText(orphan, "x");
        Assert.Equal(0, f.Run("add", "key-word", "zz").Exit);
        Assert.False(File.Exists(orphan));
    }

    [UnixFact]
    public void RemoveAttachSetting_RemovesExactlyThatEntry()
    {
        using var f = new RuleFixture();
        f.WriteRules($$"""
            {"attach_settings": [
              {"id": "0123456789abcdef", "location": "/srv/a.yaml#token_url@1", "value_mac": "{{Mac}}"},
              {"id": "fedcba9876543210", "location": "/srv/a.yaml#token_host@1", "value_mac": "{{Mac}}"}
            ]}
            """);
        var run = f.Run("remove", "attach-setting", "/srv/a.yaml#token_url@1");
        Assert.Equal($"Removed '/srv/a.yaml#token_url@1' from attach_settings in {f.RulesPath}.\n", run.Out);
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(f.RulesPath));
        Assert.Equal(["/srv/a.yaml#token_host@1"],
            doc.RootElement.GetProperty("attach_settings").EnumerateArray().Select(e => e.GetProperty("location").GetString()));
    }

    // ---------------------------------------------------------------- brief B3d (#171), D1: the write keeps the policy

    [UnixFact]
    public void Write_KeepsPolicy()
    {
        using var f = new RuleFixture();
        f.WriteRules(PolicyFile.Json($$"""[{"id": "0123456789abcdef", "location": "/srv/a.yaml#token_url@1", "value_mac": "{{Mac}}"}]"""));
        foreach (var args in new[]
                 {
                     new[] { "add", "key-word", "zz" }, ["remove", "key-word", "zz"], ["remove", "attach-setting", "/srv/a.yaml#token_url@1"],
                 })
        {
            var run = f.Run(args);
            Assert.True(run.Exit == 0, $"{string.Join(' ', args)}: exit {run.Exit}");
            PolicyFile.Kept(File.ReadAllBytes(f.RulesPath), string.Join(' ', args));
        }
    }

    [UnixFact]
    public void Write_EmptyListDropped()
    {
        using var f = new RuleFixture();
        f.WriteRules("""{"attach_ptrace_check": "off", "attach_allow_terminals": []}""");
        Assert.Equal(0, f.Run("add", "key-word", "zz").Exit);
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(f.RulesPath));
        Assert.False(doc.RootElement.TryGetProperty("attach_allow_terminals", out _), "the empty list was written");
        Assert.Equal("off", doc.RootElement.GetProperty("attach_ptrace_check").GetString());
    }

    [UnixFact]
    public void Write_NoPolicy_Unchanged()
    {
        using var f = new RuleFixture();
        f.WriteRules("""{"key_words": ["yy"], "exclude_keys": ["legacy"]}""");
        Assert.Equal(0, f.Run("add", "key-word", "zz").Exit);
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(f.RulesPath));
        Assert.Equal(DetectionRulesFile.Lists, doc.RootElement.EnumerateObject().Select(p => p.Name));
    }

    // ---------------------------------------------------------------- R5

    [Fact]
    public void R5_AForeignUserInode_RefusesEveryForm_NothingRead()
    {
        var fs = new FakeRulesFileSystem().WithFile("{}");
        using var m = new FleetMachine("rule-r5");
        using var _ = new RulesSeams(RulesSeams.Fake(fs), FakeNamespaceCalls.ForeignUser());
        foreach (var args in new[] { new[] { "list" }, ["add", "key-word", "zz"], ["remove", "key-word", "zz"] })
        {
            var (exit, stdout, stderr) = ExtractTestText.Run(m, ["extract", "rule", .. args]);
            Assert.Equal((1, ""), (exit, stdout));
            Assert.Contains(ExtractCommand.ForeignNamespaceRefusal, stderr);
        }
        Assert.Empty(fs.Asked);
    }

    [Fact]
    public void R5_TheKernelReason_GivesThe611Text()
    {
        using var m = new FleetMachine("rule-kernel");
        using var _ = new RulesSeams(RulesSeams.Fake(new FakeRulesFileSystem()), new FakeNamespaceCalls { UserIoctlErrno = 25 });
        var (exit, _, stderr) = ExtractTestText.Run(m, "extract", "rule", "list");
        Assert.Equal(1, exit);
        Assert.Contains(ExtractCommand.KernelRefusal, stderr);
    }

    [Fact]
    public void R5_AProvedUser_AndUnprovedMount_RunsWithTheWarning()
    {
        using var m = new FleetMachine("rule-mount");
        using var _ = new RulesSeams(RulesSeams.Fake(new FakeRulesFileSystem().WithFile("{\"key_words\": [\"zz\"]}")),
            new FakeNamespaceCalls { MountInode = 1 });
        var (exit, stdout, stderr) = ExtractTestText.Run(m, "extract", "rule", "list");
        Assert.Equal(0, exit);
        Assert.Equal(ExtractCommand.MountWarning + "\n", stderr);
        Assert.Contains("  key_words: zz", stdout);
    }

    [UnixFact]
    public void WithoutSudo_AddRefuses()
    {
        if (Environment.IsPrivilegedProcess)
            return;
        using var f = new RuleFixture();
        f.Machine.Sudo = false;
        var (exit, _, stderr) = f.Run("add", "key-word", "zz");
        Assert.Equal(1, exit);
        Assert.Contains("requires", stderr);
        Assert.False(File.Exists(f.RulesPath));
    }

    [UnixFact]
    public void TheConfigFolder_GainsNothing()
    {
        using var f = new RuleFixture();
        var before = Directory.GetFileSystemEntries(f.Machine.Dir, "*", SearchOption.AllDirectories).Order().ToArray();
        f.Run("add", "key-word", "zz");
        f.Run("list");
        f.Run("remove", "key-word", "zz");
        Assert.Equal(before, Directory.GetFileSystemEntries(f.Machine.Dir, "*", SearchOption.AllDirectories).Order().ToArray());
    }

    // ---------------------------------------------------------------- list

    [Fact]
    public void List_PrintsEverything_NeverAMac()
    {
        var (m, root) = DetectionRulesFileTests.WorkTree("{\"key_words\": [\"qq\"]}");
        using var _ = m;
        var fs = new FakeRulesFileSystem().WithFile($$"""
            {"key_words": ["zz"], "value_prefixes": ["acme_"], "exclude_keys": ["legacy"], "exclude_paths": ["vendor/**"],
             "attach_settings": [{"id": "0123456789abcdef", "location": "/srv/a.yaml#token_url@1", "value_mac": "{{Mac}}"}]}
            """);
        using var seams = new RulesSeams(RulesSeams.Fake(fs));
        var (exit, stdout, _) = ExtractTestText.Run(m, "extract", "rule", "list");
        Assert.Equal(0, exit);
        Assert.Contains("Built-in key words: password, passwd", stdout);
        Assert.Contains("Built-in key word pairs: api key", stdout);
        Assert.Contains("Built-in value prefixes: ghp_", stdout);
        Assert.Contains("Built-in key exclusions:", stdout);
        Assert.Contains($"Operator rules file: {FakeRulesFileSystem.RulesPath}\n  key_words: zz\n  value_prefixes: acme_\n  exclude_keys: legacy\n" +
            "  exclude_paths: vendor/**\n  attach_settings:\n    0123456789abcdef  /srv/a.yaml#token_url@1\n", stdout);
        Assert.DoesNotContain(Mac, stdout);
        Assert.Contains($"Repository file: {DetectionRulesFile.RepositoryPath(root)}\n  key_words: qq\n", stdout);
    }

    [Fact]
    public void List_EachStateText()
    {
        using var m = new FleetMachine("rule-states");
        m.CurrentDirectory = () => m.Dir;
        string ListWith(FakeRulesFileSystem fs, ProcessHardening.Platform platform = ProcessHardening.Platform.Linux)
        {
            using var _ = new RulesSeams(RulesSeams.Fake(fs, platform));
            var (exit, stdout, _) = ExtractTestText.Run(m, "extract", "rule", "list");
            Assert.Equal(0, exit);
            return stdout;
        }
        Assert.Contains("Operator rules file: (none)\nRepository file: (none)\n", ListWith(new FakeRulesFileSystem()));
        var ignored = new FakeRulesFileSystem().WithFile("{}", mode: (UnixFileMode)0x1B6);
        Assert.Contains($"Operator rules file: (ignored: {FakeRulesFileSystem.RulesPath} is writable by its group or others)", ListWith(ignored));
        Assert.Contains($"Operator rules file: (invalid: {FakeRulesFileSystem.RulesPath}: the top level must be a JSON object.)",
            ListWith(new FakeRulesFileSystem().WithFile("[]")));
        Assert.Contains("Operator rules file: (not supported on Windows)",
            ListWith(new FakeRulesFileSystem(), ProcessHardening.Platform.Windows));
    }

    [UnixFact]
    public void List_AKeyWithLF_PrintsAsOneLine()
    {
        using var m = new FleetMachine("rule-lf");
        var root = Path.Combine(m.Dir, "a\nb");
        Directory.CreateDirectory(Path.Combine(root, ".git"));
        Directory.CreateDirectory(Path.Combine(root, ".tswap"));
        File.WriteAllText(DetectionRulesFile.RepositoryPath(root), "{\"key_words\": []}");
        m.CurrentDirectory = () => root;
        using var _ = new RulesSeams(RulesSeams.Fake(new FakeRulesFileSystem()));
        var (_, stdout, _) = ExtractTestText.Run(m, "extract", "rule", "list");
        var line = stdout.Split('\n').Single(l => l.StartsWith("Repository file:", StringComparison.Ordinal));
        Assert.Equal($"Repository file: {Path.Combine(m.Dir, "a?b", ".tswap", "detection.json")}", line);
    }

    [WindowsFact]
    public void Windows_ListSaysUnsupported_AddAndRemoveRefuse()
    {
        using var m = new FleetMachine("rule-win");
        using var _ = new RulesSeams(DetectionRulesFile.Default());
        Assert.Contains("(not supported on Windows)", ExtractTestText.Run(m, "extract", "rule", "list").Out);
        Assert.Contains(ExtractCommand.WindowsRefusal, ExtractTestText.Run(m, "extract", "rule", "add", "key-word", "zz").Err);
        Assert.Contains(ExtractCommand.WindowsRefusal, ExtractTestText.Run(m, "extract", "rule", "remove", "key-word", "zz").Err);
    }

    // ---------------------------------------------------------------- help

    [Fact]
    public void Help_PrintsTheSentence()
    {
        using var m = new FleetMachine("rule-help");
        using var _ = new RulesSeams(RulesSeams.Fake(new FakeRulesFileSystem()));
        foreach (var args in new[] { new[] { "extract", "rule" }, ["extract", "rule", "--help"] })
        {
            var (exit, stdout, _) = ExtractTestText.Run(m, args);
            Assert.Equal(0, exit);
            Assert.Contains(ExtractCommand.HelpSentence, stdout);
        }
        var usage = ExtractTestText.Run(m, "extract", "rule", "add", "key-word");
        Assert.Equal(1, usage.Exit);
        Assert.Contains(ExtractCommand.HelpSentence, usage.Err);
    }

    [DllImport("libc")]
    private static extern uint umask(uint mask);
}
