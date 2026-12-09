using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3d (#171): the operator's policy for <c>rule add|move attach-setting</c>: the ptrace check (D2), the order of
/// step 1 with the rules file read first (D6), and (Task 4) the chain check with the policy (D4). Unmarked rows call
/// <see cref="AttachRuleChecks.Check"/> under <see cref="AttachSeams"/> and inspect what it returns or throws.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class AttachPolicyTests : IDisposable
{
    private const string L = "/srv/app/config.yaml#auth.token_url@1";
    private const string P = FakeRulesFileSystem.RulesPath;
    private static readonly byte[] Zero = [0x30, 0x0a];
    private static readonly byte[] One = [0x31, 0x0a];
    private readonly FleetMachine _machine = new("attach-policy");

    public void Dispose() => _machine.Dispose();

    /// <summary>A Linux rules location over a fake file system holding <paramref name="json"/> (null: no file).</summary>
    private static RulesLocation Rules(string? json = null, UnixFileMode mode = (UnixFileMode)0x1A4)
    {
        var fs = new FakeRulesFileSystem();
        if (json is not null)
            fs.WithFile(json, mode: mode);
        return RulesSeams.Fake(fs);
    }

    /// <summary>The checks' result (its terminal disposed) or refusal.</summary>
    private (AttachRuleChecks.Checked? Result, TswapException? Error) Check()
    {
        var ctx = _machine.Context(new FakeConsole(""), ["extract", "rule", "add", "attach-setting", L]);
        try
        {
            var result = AttachRuleChecks.Check(ctx, "add", [L]);
            result.Terminal.Dispose();
            return (result, null);
        }
        catch (TswapException ex)
        {
            return (null, ex);
        }
    }

    // ---------------------------------------------------------------- D2: Yama's file

    public static TheoryData<string?, int?> YamaRows() => new()
    {
        { "300a", 0 }, { "310a", 1 }, { "320a", 2 }, { "330a", 3 }, { null, null },
        { "", 0 }, { "31", 0 }, { "310d0a", 0 }, { "310a310a", 0 }, { "20310a", 0 }, { "2b310a", 0 }, { "2d310a", 0 }, { "30310a", 0 },
        { "3100", 0 }, { "340a", 0 }, { "390a", 0 }, { string.Concat(Enumerable.Repeat("31", 17)), 0 },
    };

    [Theory]
    [MemberData(nameof(YamaRows))]
    public void Yama_Parse(string? hex, int? expected)
    {
        Assert.Equal(expected, AttachRuleChecks.PtraceScopeValue(hex is null ? null : Convert.FromHexString(hex)));
    }

    // ---------------------------------------------------------------- D2: the decision

    [Fact]
    public void Ptrace_Table()
    {
        var scopes = new (string Name, byte[]? Bytes)[] { ("0", Zero), ("1", One), ("2", [0x32, 0x0a]), ("3", [0x33, 0x0a]), ("null", null) };
        foreach (var setting in new[] { "off", "warn", "refuse" })
        {
            foreach (var (name, bytes) in scopes)
            {
                var row = $"{setting} at {name}";
                using var s = new AttachSeams(Rules($"{{\"attach_ptrace_check\": \"{setting}\"}}"));
                var asked = 0;
                AttachRuleChecks.PtraceScope = () => { asked++; return bytes; };
                var (result, error) = Check();
                switch (setting, name)
                {
                    case ("off", _):
                        Assert.True(asked == 0 && error is null && result!.Warnings.Count == 0, row);
                        break;
                    case (_, "1" or "2" or "3"):
                        Assert.True(asked == 1 && error is null && result!.Warnings.Count == 0, row);
                        break;
                    case ("warn", "0"):
                        Assert.True(error is null && result!.Warnings.SequenceEqual([AttachRuleChecks.PtraceWarning]), row);
                        break;
                    case ("warn", "null"):
                        Assert.True(error is null && result!.Warnings.SequenceEqual([AttachRuleChecks.YamaAbsentWarning]), row);
                        break;
                    case ("refuse", "0"):
                        Assert.True(error?.Message == AttachRuleChecks.PtraceRefusal, row);
                        break;
                    default:
                        Assert.True(error?.Message == AttachRuleChecks.YamaAbsentRefusal, row);
                        break;
                }
            }
        }
    }

    [Fact]
    public void Ptrace_Default()
    {
        foreach (var (name, json) in new[] { ("no key", "{\"key_words\": [\"zz\"]}"), ("no file", (string?)null) })
        {
            using var s = new AttachSeams(Rules(json));
            AttachRuleChecks.PtraceScope = () => Zero;
            var (result, error) = Check();
            Assert.True(error is null && result!.Warnings.SequenceEqual([AttachRuleChecks.PtraceWarning]), name);
        }
    }

    [Fact]
    public void Warnings_OnlyWhenStep1Passes()
    {
        using var s = new AttachSeams(Rules());
        AttachRuleChecks.PtraceScope = () => Zero;
        s.Table = FakeProcessTable.Clean().With(900, 1, environ: "TMUX=x\0");
        var (result, error) = Check();
        Assert.Null(result);
        Assert.Equal(AttachRuleChecks.MultiplexerRefusal, error?.Message);
    }

    [Fact]
    public void RulesFile_Untrusted_NoDefault()
    {
        using var s = new AttachSeams(Rules("{\"attach_ptrace_check\": \"off\", \"attach_allow_terminals\": [\"tmux\"]}", (UnixFileMode)0x1B6));
        var asked = 0;
        AttachRuleChecks.PtraceScope = () => { asked++; return Zero; };
        s.Table = FakeProcessTable.Clean().With(900, 1, environ: "TMUX=x\0");
        var (_, error) = Check();
        Assert.Equal(DetectionRulesFile.Refusal($"{P} is writable by its group or others"), error?.Message);
        Assert.True(asked == 0 && s.Table.Reads == 0 && !s.Table.SelfAsked, "the ptrace seam or the process table was asked");
    }

    [Fact]
    public void Architecture_PresentFile()
    {
        var location = Rules("{}");
        ((FakeRulesFileSystem)location.FileSystem).CanOpen = false;
        using var s = new AttachSeams(location);
        AttachRuleChecks.Architecture = () => System.Runtime.InteropServices.Architecture.Wasm;
        var (_, error) = Check();
        Assert.Equal(DetectionRulesFile.Refusal($"{P} {DetectionRulesFile.UnknownFlagsPhrase}"), error?.Message);
    }

    // ---------------------------------------------------------------- D2: the real file is never read in a test

    [Fact]
    public void Scope_ThrowsOnRealRead()
    {
        // Scope()'s own guard alone: the module initialiser's is off here, and the read is a fake (never the real file).
        var read = AttachRuleChecks.YamaFileRead;
#if DEBUG
        var forbidden = AttachRuleChecks.RealYamaReadForbidden;
        AttachRuleChecks.RealYamaReadForbidden = false;
#endif
        AttachRuleChecks.YamaFileRead = _ => One;
        try
        {
            using var _ = AttachRuleChecks.Scope();
            Assert.Throws<InvalidOperationException>(() => AttachRuleChecks.PtraceScope());
        }
        finally
        {
            AttachRuleChecks.YamaFileRead = read;
#if DEBUG
            AttachRuleChecks.RealYamaReadForbidden = forbidden;
#endif
        }
    }

#if DEBUG
    [Fact]
    public void Default_ThrowsInTests()
    {
        var read = AttachRuleChecks.YamaFileRead;
        var count = 0;
        AttachRuleChecks.YamaFileRead = _ => { count++; return One; };
        try
        {
            Assert.True(AttachRuleChecks.RealYamaReadForbidden, "the module initialiser didn't run");
            Assert.Throws<InvalidOperationException>(() => AttachRuleChecks.DefaultPtraceScope());
            Assert.Equal(0, count);
        }
        finally
        {
            AttachRuleChecks.YamaFileRead = read;
        }
    }
#endif

    // ---------------------------------------------------------------- D6: the whole command (Linux)

    /// <summary>Runs <c>extract rule</c> in process, keeping what stderr held when the prompt was read.</summary>
    private static (int Exit, string Err, string? AtPrompt) Run(AddFixture f, params string[] args)
    {
        string[] full = ["extract", "rule", .. args];
        var console = new FakeConsole("");
        string? atPrompt = null;
        f.Terminal.OnRead = () => atPrompt ??= console.ErrorText.ReplaceLineEndings("\n");
        var exit = CliRunner.Run(f.Scan.Machine.Context(console, full), full);
        return (exit, console.ErrorText.ReplaceLineEndings("\n"), atPrompt);
    }

    private static int Count(string text, string part)
    {
        var n = 0;
        for (var i = text.IndexOf(part, StringComparison.Ordinal); i >= 0; i = text.IndexOf(part, i + part.Length, StringComparison.Ordinal))
            n++;
        return n;
    }

    [LinuxFact]
    public void Warnings_BeforeVault()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", AttachRunTests.Chart);
        AttachRuleChecks.PtraceScope = () => Zero;
        var (exit, err, atPrompt) = Run(f, "add", "attach-setting", f.Location()); // no answer: the read cancels
        Assert.Equal(1, exit);
        Assert.True(err.StartsWith(AttachRuleChecks.PtraceWarning + "\n", StringComparison.Ordinal), "the warning isn't stderr's first line");
        Assert.Equal(1, Count(err, AttachRuleChecks.PtraceWarning));
        Assert.True(atPrompt is not null && atPrompt.Contains(AttachRuleChecks.PtraceWarning, StringComparison.Ordinal), "the warning came after the prompt");
    }

    [LinuxFact]
    public void Move_EntryRefusal_NoWarning()
    {
        using var f = new AddFixture();
        AttachRuleChecks.PtraceScope = () => Zero;
        var (exit, err, _) = Run(f, "move", "attach-setting", f.Location("a/a.yaml"), f.Location("b/a.yaml"));
        Assert.Equal(1, exit);
        Assert.Contains(ExtractAttachRule.NoOldEntry(f.Location("a/a.yaml")), err);
        Assert.DoesNotContain("Warning:", err);
    }

    [LinuxFact]
    public void LoadWarnings_NotPrinted()
    {
        using var f = new AddFixture();
        f.Rules.WithFile("{\"attach_allow_terminals\": [\"kitty\", \"kitty\"]}");
        f.Write("a.yaml", AttachRunTests.Chart);
        AttachRuleChecks.PtraceScope = () => One;
        var (exit, err, atPrompt) = Run(f, "add", "attach-setting", f.Location());
        Assert.True(exit == 1 && atPrompt is not null, "the run didn't reach the prompt");
        // Ruling (B3c as built): the location read runs B3c's scan, whose own load of the operator file prints its warnings
        // once (ExtractScan's LoadOperator with the command's warn); step 10's read adds none, so the line appears once.
        Assert.Equal(1, Count(err, "repeats"));
    }

    [LinuxFact]
    public void Move_UsesStep1Read()
    {
        using var f = new AddFixture();
        f.Write("a/a.yaml", AttachRunTests.Chart);
        f.Write("b/a.yaml", AttachRunTests.Chart);
        f.Terminal.Answer(AttachRunTests.Url);
        Assert.Equal(0, f.Add(f.Location("a/a.yaml")).Exit);
        var counting = new CountingRules(f.Rules);
        DetectionRulesFile.Location = RulesSeams.Fake(f.Rules) with { FileSystem = counting };
        // The location read starts after the vault has opened: the opens counted by then are the ones before the vault.
        var beforeVault = -1;
        AttachLocationRead.Calls = new FirstCallWatch(AttachLocationRead.Calls, () => beforeVault = beforeVault < 0 ? counting.Opens : beforeVault);
        f.Terminal.Answer(AttachRunTests.Url);
        var run = f.Move(f.Location("a/a.yaml"), f.Location("b/a.yaml"));
        Assert.Equal(0, run.Exit);
        Assert.Equal(1, beforeVault); // step 10's read, once; the entry checks use it
    }

    /// <summary>Forwards every location call; runs <paramref name="first"/> at each (the caller keeps the first).</summary>
    private sealed class FirstCallWatch(AttachLocationRead.ILocationCalls inner, Action first) : AttachLocationRead.ILocationCalls
    {
        public string? RealPath(string path) { first(); return inner.RealPath(path); }
        public AttachLocationRead.Statx? StatxPath(string path) { first(); return inner.StatxPath(path); }
        public int Open(string path, int flags) { first(); return inner.Open(path, flags); }
        public AttachLocationRead.Statx? StatxFd(int fd) => inner.StatxFd(fd);
        public string? ReadLink(string path) => inner.ReadLink(path);
        public int Read(int fd, Span<byte> into) => inner.Read(fd, into);
        public void Close(int fd) => inner.Close(fd);
    }

    /// <summary>Forwards every call; counts the rules file's opens.</summary>
    private sealed class CountingRules(FakeRulesFileSystem inner) : IRulesFileSystem
    {
        public int Opens { get; private set; }
        public bool CanOpenNoFollow => inner.CanOpenNoFollow;
        public string? RealPath(string path, out int errno) => inner.RealPath(path, out errno);
        public RulesStat? LStat(string path) => inner.LStat(path);
        public IRulesFile? OpenNoFollow(string path, out int errno)
        {
            if (path == P)
                Opens++;
            return inner.OpenNoFollow(path, out errno);
        }
        public int MakeDirectory(string path, UnixFileMode mode) => inner.MakeDirectory(path, mode);
        public int Chmod(string path, UnixFileMode mode) => inner.Chmod(path, mode);
        public IDisposable? TryLock(string path, out bool heldElsewhere) => inner.TryLock(path, out heldElsewhere);
        public IReadOnlyList<string> ListNames(string folder) => inner.ListNames(folder);
        public void Delete(string path) => inner.Delete(path);
        public void CreateExclusive(string path, byte[] bytes) => inner.CreateExclusive(path, bytes);
        public void FsyncFile(string path) => inner.FsyncFile(path);
        public void Rename(string from, string to) => inner.Rename(from, to);
        public void FsyncFolder(string folder) => inner.FsyncFolder(folder);
    }
}
