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
        { "", AttachRuleChecks.UnknownScope }, { "31", AttachRuleChecks.UnknownScope }, { "310d0a", AttachRuleChecks.UnknownScope }, { "310a310a", AttachRuleChecks.UnknownScope }, { "20310a", AttachRuleChecks.UnknownScope }, { "2b310a", AttachRuleChecks.UnknownScope }, { "2d310a", AttachRuleChecks.UnknownScope }, { "30310a", AttachRuleChecks.UnknownScope },
        { "3100", AttachRuleChecks.UnknownScope }, { "340a", AttachRuleChecks.UnknownScope }, { "390a", AttachRuleChecks.UnknownScope }, { string.Concat(Enumerable.Repeat("31", 17)), AttachRuleChecks.UnknownScope },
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
        var scopes = new (string Name, byte[]? Bytes)[]
        {
            ("0", Zero), ("1", One), ("2", [0x32, 0x0a]), ("3", [0x33, 0x0a]), ("null", null),
            ("other", [0x34, 0x0a]), ("long", new byte[17]),
        };
        foreach (var setting in new[] { "off", "warn", "refuse" })
        {
            foreach (var (name, bytes) in scopes)
            {
                using var s = new AttachSeams(Rules($"{{\"attach_ptrace_check\": \"{setting}\"}}"));
                var asked = 0;
                AttachRuleChecks.PtraceScope = () => { asked++; return bytes; };
                var (result, error) = Check();

                var (warning, refusal) = (setting, name) switch
                {
                    ("off", _) or (_, "1" or "2" or "3") => ((string?)null, (string?)null),
                    ("warn", "0") => (AttachRuleChecks.PtraceWarning, null),
                    ("warn", "null") => (AttachRuleChecks.YamaAbsentWarning, null),
                    ("warn", _) => (AttachRuleChecks.YamaUnknownWarning, null),
                    (_, "0") => (null, AttachRuleChecks.PtraceRefusal),
                    (_, "null") => (null, AttachRuleChecks.YamaAbsentRefusal),
                    _ => (null, AttachRuleChecks.YamaUnknownRefusal),
                };
                var row = $"{setting} at {name}";
                Assert.Equal((row, "asked", setting == "off" ? 0 : 1), (row, "asked", asked));
                Assert.Equal((row, "refusal", refusal), (row, "refusal", error?.Message));
                Assert.Equal((row, "warnings", warning ?? ""), (row, "warnings", result is null ? "" : string.Join("\n", result.Warnings)));
            }
        }
    }

    /// <summary>#551: the reader hands a too long file on as such (17 bytes), so it isn't taken for a missing one.</summary>
    [Theory]
    [InlineData(2, 2)]
    [InlineData(16, 16)]
    [InlineData(17, 17)]
    [InlineData(40, 17)]
    public void Yama_ReadsAtMost17Bytes(int size, int read)
    {
        var path = Path.Combine(_machine.Dir, "ptrace_scope");
        File.WriteAllBytes(path, new byte[size]);
        Assert.Equal(read, AttachRuleChecks.YamaFileRead(path)?.Length);
        Assert.Null(AttachRuleChecks.YamaFileRead(path + "-absent"));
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
        Assert.Equal(AttachRuleChecks.TerminalRefusal("tmux"), error?.Message);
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
        // #551: the guard is off only while the reader is the fake.
        var read = AttachRuleChecks.YamaFileRead;
        AttachRuleChecks.YamaFileRead = _ => One;
#if DEBUG
        var forbidden = AttachRuleChecks.RealYamaReadForbidden;
        AttachRuleChecks.RealYamaReadForbidden = false;
#endif
        try
        {
            using var _ = AttachRuleChecks.Scope();
            Assert.Throws<InvalidOperationException>(() => AttachRuleChecks.PtraceScope());
        }
        finally
        {
#if DEBUG
            AttachRuleChecks.RealYamaReadForbidden = forbidden;
#endif
            AttachRuleChecks.YamaFileRead = read;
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

    // ---------------------------------------------------------------- D4: the chain check with the policy

    /// <summary>D3's shown names, written out (so a change in TerminalMarkers shows here).</summary>
    private static readonly Dictionary<string, string> ShownNames = new(StringComparer.Ordinal)
    {
        ["tmux"] = "tmux", ["screen"] = "GNU Screen", ["zellij"] = "Zellij", ["dtach"] = "dtach", ["abduco"] = "abduco",
        ["vscode"] = "VS Code's terminal", ["jetbrains"] = "a JetBrains IDE's terminal", ["kitty"] = "kitty", ["wezterm"] = "WezTerm",
        ["konsole"] = "Konsole", ["neovim"] = "Neovim's terminal", ["vim"] = "Vim's terminal", ["emacs"] = "an Emacs terminal or shell",
    };

    private static string Terminal(string name) =>
        $"rule add|move attach-setting refuses to run inside {ShownNames[name]}: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal {name} (the entry '{name}' in attach_allow_terminals in {P}). Nothing was recorded.";

    private static string Variable(string entry) =>
        $"rule add|move attach-setting refuses to run here: a process this terminal runs under matches '{entry}', which the operator's rules list in attach_terminal_variables in {P}. If this terminal is safe, remove it: sudo tswap extract rule remove terminal-variable '{entry}'. Nothing was recorded.";

    private static string Program(string entry) =>
        $"rule add|move attach-setting refuses to run here: a process this terminal runs under is named with '{entry}', which the operator's rules list in attach_terminal_programs in {P}. If this terminal is safe, remove it: sudo tswap extract rule remove terminal-program '{entry}'. Nothing was recorded.";

    private static string Allowed(string name) =>
        $"Warning: this runs inside {ShownNames[name]}, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.";

    /// <summary>The policy's JSON: each argument a JSON list's inside (null: the key absent).</summary>
    private static string Policy(string? allow = null, string? variables = null, string? programs = null) =>
        "{" + string.Join(", ", new[]
        {
            allow is null ? null : $"\"attach_allow_terminals\": [{allow}]",
            variables is null ? null : $"\"attach_terminal_variables\": [{variables}]",
            programs is null ? null : $"\"attach_terminal_programs\": [{programs}]",
        }.Where(x => x is not null)) + "}";

    /// <summary>This process under the given ancestors (900, 899, ...), the last under PID 1; the session chain PID 1 alone.</summary>
    private static FakeProcessTable Ancestors(params (string Comm, string Environ)[] up)
    {
        var table = new FakeProcessTable().With(Environment.ProcessId, 900).With(1, 0, "systemd");
        for (var i = 0; i < up.Length; i++)
            table.With(900 - i, i == up.Length - 1 ? 1 : 899 - i, up[i].Comm, up[i].Environ);
        return table;
    }

    private (AttachRuleChecks.Checked? Result, TswapException? Error) Chain(string json, FakeProcessTable table, int session = 1)
    {
        using var s = new AttachSeams(Rules(json));
        s.Table = table;
        s.Terminal.Session = session;
        return Check();
    }

    [Theory]
    [MemberData(nameof(AttachRuleChecksTests.Markers), MemberType = typeof(AttachRuleChecksTests))]
    public void Builtin_EachMarker_Named(string comm, string environ, string name)
    {
        var (_, error) = Chain("{}", Ancestors((comm, environ)));
        Assert.Equal(Terminal(name), error?.Message);
    }

    [Fact]
    public void Marked_Unchanged()
    {
        var rows = AttachRuleChecksTests.Markers().Select(r => ((string)r[0], (string)r[1]))
            .Append(("bash", "TERM_PROGRAM=gnome-terminal\0TMUXX=1\0XTMUX=1\0NVIM_APPNAME=x\0KITTY=1\0kitty_window_id=1\0INSIDE_EMACSX=1\0"))
            .Append(("foot", "ALACRITTY_SOCKET=/run/a\0TERM_PROGRAM=WarpTerminal\0"));
        foreach (var (comm, environ) in rows)
        {
            var facts = new ProcessFacts(900, 1, System.Text.Encoding.ASCII.GetBytes(comm), System.Text.Encoding.UTF8.GetBytes(environ));
            var builtin = AttachRuleChecks.Matches(facts, TerminalPolicy.Default).Any(m => m.Kind is AttachRuleChecks.MatchKind.Builtin);
            Assert.Equal((comm, environ, builtin), (comm, environ, AttachRuleChecks.Marked(facts)));
        }
    }

    [Fact]
    public void Allowed_Warns()
    {
        var (result, error) = Chain(Policy(allow: "\"kitty\""), Ancestors(("bash", "KITTY_WINDOW_ID=1\0"), ("kitty", "PATH=/usr/bin\0")));
        Assert.Null(error);
        Assert.Equal([Allowed("kitty")], result!.Warnings);
    }

    [Fact]
    public void Warnings_Order()
    {
        using var s = new AttachSeams(Rules("{\"attach_ptrace_check\": \"warn\", \"attach_allow_terminals\": [\"kitty\"]}"));
        AttachRuleChecks.PtraceScope = () => Zero;
        s.Table = Ancestors(("bash", "KITTY_PID=1\0"));
        s.Terminal.Session = 1;
        var (result, error) = Check();
        Assert.Null(error);
        Assert.Equal([AttachRuleChecks.PtraceWarning, Allowed("kitty")], result!.Warnings);
    }

    [Fact]
    public void Allowed_TwoNames()
    {
        var (result, error) = Chain(Policy(allow: "\"kitty\", \"tmux\""), Ancestors(("bash", "TMUX=1\0"), ("bash", "KITTY_PID=1\0")));
        Assert.Null(error);
        Assert.Equal([Allowed("tmux"), Allowed("kitty")], result!.Warnings);
    }

    [Fact]
    public void Allowed_OtherRefuses()
    {
        var (result, error) = Chain(Policy(allow: "\"kitty\""), Ancestors(("bash", "KITTY_PID=1\0"), ("bash", "TMUX=1\0")));
        Assert.Null(result);
        Assert.Equal(Terminal("tmux"), error?.Message);
    }

    [Fact]
    public void Allowed_OnlyItsGroup()
    {
        var (_, error) = Chain(Policy(allow: "\"neovim\""), Ancestors(("bash", "VIM_TERMINAL=901\0")));
        Assert.Equal(Terminal("vim"), error?.Message);
    }

    [Fact]
    public void Allowed_SessionChain()
    {
        var table = new FakeProcessTable().With(Environment.ProcessId, 1).With(1, 0, "systemd").With(700, 600)
            .With(600, 1, "bash", "WEZTERM_PANE=0\0");
        var (result, error) = Chain(Policy(allow: "\"wezterm\""), table, session: 700);
        Assert.Null(error);
        Assert.Equal([Allowed("wezterm")], result!.Warnings);
    }

    [Fact]
    public void Added_Variable()
    {
        var json = Policy(variables: "\"FOOTERM_SOCKET\"");
        foreach (var environ in new[] { "FOOTERM_SOCKET=x\0", "FOOTERM_SOCKET=\0", "FOOTERM_SOCKET\0" })
            Assert.Equal((environ, Variable("FOOTERM_SOCKET")), (environ, Chain(json, Ancestors(("bash", environ))).Error?.Message));
        foreach (var environ in new[] { "footerm_socket=x\0", "FOOTERM_SOCKETX=1\0", "XFOOTERM_SOCKET=1\0" })
            Assert.Equal((environ, null), (environ, Chain(json, Ancestors(("bash", environ))).Error?.Message));
    }

    [Fact]
    public void Added_Program()
    {
        var json = Policy(programs: "\"foot\"");
        foreach (var comm in new[] { "foot", "FOOT", "footclient" })
            Assert.Equal((comm, Program("foot")), (comm, Chain(json, Ancestors((comm, "PATH=/usr/bin\0"))).Error?.Message));
        foreach (var comm in new[] { "xfoot", "fo" })
            Assert.Equal((comm, null), (comm, Chain(json, Ancestors((comm, "PATH=/usr/bin\0"))).Error?.Message));
    }

    [Fact]
    public void Added_ValueMarker()
    {
        var json = Policy(variables: "\"TERM_PROGRAM=WarpTerminal\"");
        string[] refused = ["TERM_PROGRAM=WarpTerminal\0", "TERM_PROGRAM=warpterminal\0", "TERM_PROGRAM=x\0TERM_PROGRAM=WarpTerminal\0"];
        string[] passed =
        [
            "TERM_PROGRAM=WarpTerminal2\0", "TERM_PROGRAM=Warp\0", "TERM_PROGRAM=WarpTerminal \0", "TERM_PROGRAM\0",
            "term_program=WarpTerminal\0", "TERM_PROGRAM=Warp\u00e9Terminal\0",
        ];
        foreach (var environ in refused)
            Assert.Equal((environ, Variable("TERM_PROGRAM=WarpTerminal")), (environ, Chain(json, Ancestors(("bash", environ))).Error?.Message));
        foreach (var environ in passed)
            Assert.Equal((environ, null), (environ, Chain(json, Ancestors(("bash", environ))).Error?.Message));
    }

    [Fact]
    public void Added_ValueWithEquals()
    {
        var json = Policy(variables: "\"X=a=b\"");
        foreach (var environ in new[] { "X=a=b\0", "X=A=B\0" })
            Assert.Equal((environ, Variable("X=a=b")), (environ, Chain(json, Ancestors(("bash", environ))).Error?.Message));
        foreach (var environ in new[] { "X=a\0", "X=a=b=c\0" })
            Assert.Equal((environ, null), (environ, Chain(json, Ancestors(("bash", environ))).Error?.Message));
    }

    [Fact]
    public void Added_ValueEqualBuiltIn()
    {
        var (_, error) = Chain(Policy(allow: "\"vscode\"", variables: "\"TERM_PROGRAM=VSCode\""), Ancestors(("bash", "TERM_PROGRAM=vscode\0")));
        Assert.Equal(Variable("TERM_PROGRAM=VSCode"), error?.Message);
    }

    [Fact]
    public void Added_NotLiftedByAllow()
    {
        var (_, error) = Chain(Policy(allow: "\"tmux\"", programs: "\"tm\""), Ancestors(("tmux", "PATH=/usr/bin\0")));
        Assert.Equal(Program("tm"), error?.Message);
    }

    [Fact]
    public void Added_EqualBuiltIn()
    {
        Assert.Equal(Variable("TMUX"), Chain(Policy(allow: "\"tmux\"", variables: "\"TMUX\""), Ancestors(("bash", "TMUX=1\0"))).Error?.Message);
        Assert.Equal(Program("Tmux"), Chain(Policy(allow: "\"tmux\"", programs: "\"Tmux\""), Ancestors(("tmux", "PATH=/usr/bin\0"))).Error?.Message);
    }

    [Fact]
    public void Alacritty_Unlisted()
    {
        var (result, error) = Chain("{}", Ancestors(("alacritty", "ALACRITTY_SOCKET=/run/a\0")));
        Assert.Null(error);
        Assert.Empty(result!.Warnings);
    }

    [Fact]
    public void NoProcessBytesInText()
    {
        const string Stored = "Zq9-stored-value-in-env";
        var (_, error) = Chain("{}", Ancestors(("tmux\u001b[31m", $"TMUX={Stored}\0")));
        Assert.Equal(Terminal("tmux"), error?.Message);
        TextAssert.Lacks(error!.Message, Stored);
        TextAssert.Lacks(error.Message, "\u001b");
    }

    [Fact]
    public void Unreadable_StillRefuses()
    {
        var all = string.Join(", ", ShownNames.Keys.Select(n => $"\"{n}\""));
        var table = new FakeProcessTable().With(Environment.ProcessId, 900).With(900, 800, "kitty").With(800, 1, environ: null).With(1, 0);
        var (_, error) = Chain(Policy(allow: all), table);
        Assert.Equal(AttachRuleChecks.ChainUnreadableRefusal, error?.Message);
    }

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
