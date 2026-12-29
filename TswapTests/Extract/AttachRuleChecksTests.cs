using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Agent;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>A process table over fixed facts (brief B3c Task 2): each <see cref="Read"/> answers a fresh copy, kept to check zeroing.</summary>
internal sealed class FakeProcessTable : IProcessTable
{
    private readonly Dictionary<int, (int Parent, string Comm, string? Environ)> _facts = [];

    public int? Self { get; set; } = Environment.ProcessId;

    public int Reads { get; private set; }

    public bool SelfAsked { get; private set; }

    /// <summary>Every <see cref="ProcessFacts"/> handed out, to check their environments were zeroed.</summary>
    public List<ProcessFacts> Handed { get; } = [];

    /// <summary>
    /// A process; <paramref name="environ"/> null is one whose read fails, "" one whose environ has zero bytes (handed out as
    /// it is, so the check's own zero-byte rule is what refuses it; the real table's is RealTable_ZeroEnviron's).
    /// </summary>
    public FakeProcessTable With(int pid, int parent, string comm = "bash", string? environ = "PATH=/usr/bin\0")
    {
        _facts[pid] = (parent, comm, environ);
        return this;
    }

    /// <summary>The clean default: this process under 900 (the shell) under 1, the terminal's session led by 900.</summary>
    public static FakeProcessTable Clean() =>
        new FakeProcessTable().With(Environment.ProcessId, 900).With(900, 1).With(1, 0, "systemd");

    public ProcessFacts? Read(int pid)
    {
        Reads++;
        if (!_facts.TryGetValue(pid, out var f) || f.Environ is null)
            return null;
        var facts = new ProcessFacts(pid, f.Parent, Encoding.ASCII.GetBytes(f.Comm), Encoding.UTF8.GetBytes(f.Environ));
        Handed.Add(facts);
        return facts;
    }

    public int? SelfPid()
    {
        SelfAsked = true;
        return Self;
    }
}

/// <summary>
/// Brief B3c (#171): every seam of <c>rule add|move attach-setting</c> set to pass (a proved probe, sudo escalated, the
/// invoking user, <c>legacy_tiocsti</c> 0, a clean process table, x86-64, a foreground fake terminal), inside one
/// <see cref="AttachRuleChecks.Scope"/> and <see cref="RulesSeams"/> that put everything back.
/// </summary>
internal sealed class AttachSeams : IDisposable
{
    private readonly IDisposable _scope = AttachRuleChecks.Scope();
    private readonly RulesSeams _rules;

    public readonly FakeTerminal Terminal = new() { Session = 900 };
    public FakeProcessTable Table = FakeProcessTable.Clean();
    public FakeNamespaceCalls Calls = FakeNamespaceCalls.Proved();

    public AttachSeams(RulesLocation location)
    {
        _rules = new RulesSeams(location, Calls);
        AttachRuleChecks.SudoEscalated = _ => true;
        AttachRuleChecks.InvokingUid = _ => new UnixOwnership().EffectiveUid;
        AttachRuleChecks.LegacyTiocsti = () => [0x30, 0x0a];
        AttachRuleChecks.PtraceScope = () => [0x31, 0x0a]; // brief B3d (#171), D2: Scope() makes the real read throw
        AttachRuleChecks.Processes = new TableProxy(this);
        AttachRuleChecks.Architecture = () => RuntimeInformation.ProcessArchitecture; // the real flags: the location read opens real files
        AttachRuleChecks.Terminal = _ => Terminal;
    }

    /// <summary>Puts a new namespace fake in place (RulesSeams set the first).</summary>
    public void Probe(FakeNamespaceCalls calls)
    {
        Calls = calls;
        NamespaceProbe.Calls = calls;
    }

    public void Dispose()
    {
        _rules.Dispose();
        _scope.Dispose();
    }

    /// <summary>Forwards to whatever <see cref="Table"/> is now, so a test can replace it after construction.</summary>
    private sealed class TableProxy(AttachSeams owner) : IProcessTable
    {
        public ProcessFacts? Read(int pid) => owner.Table.Read(pid);

        public int? SelfPid() => owner.Table.SelfPid();
    }
}

/// <summary>Brief B3c (#171), Task 2: the checks of <c>rule add|move attach-setting</c> (D3), in order, through their seams.</summary>
[Collection(StaticSeamCollection.Name)]
public sealed class AttachRuleChecksTests : IDisposable
{
    private const string L = "/srv/app/config.yaml#auth.token_url@1";
    private readonly FleetMachine _machine = new("attach-checks");

    public void Dispose() => _machine.Dispose();

    private static RulesLocation Location(ProcessHardening.Platform platform = ProcessHardening.Platform.Linux) =>
        RulesSeams.Fake(new FakeRulesFileSystem(), platform);

    private TswapException? Check(string verb = "add", params string[] locations)
    {
        var ctx = _machine.Context(new FakeConsole(""), ["extract", "rule", verb, "attach-setting", .. locations.DefaultIfEmpty(L)]);
        try
        {
            using var _ = AttachRuleChecks.Check(ctx, verb, locations.Length == 0 ? [L] : locations).Terminal;
            return null;
        }
        catch (TswapException ex)
        {
            return ex;
        }
    }

    [Fact]
    public void Passes_WhenEverySeamPasses()
    {
        using var s = new AttachSeams(Location());
        Assert.Null(Check());
    }

    [Fact]
    public void Order()
    {
        // Each check failing in turn, the earlier ones passing; the later seams are recorded as never asked.
        var steps = new (string Name, Action<AttachSeams> Fail, string Expected)[]
        {
            ("grammar", _ => { }, "The location isn't valid: it has a location without '#'."),
            ("r5", s => s.Probe(new FakeNamespaceCalls { OpenErrno = 38 }), ExtractCommand.KernelRefusal),
            ("escalated", _ => AttachRuleChecks.SudoEscalated = _ => false, AttachRuleChecks.SudoUserRefusal),
            ("invoking", _ => AttachRuleChecks.InvokingUid = _ => null, AttachRuleChecks.NoInvokingUserRefusal),
            ("tiocsti", _ => AttachRuleChecks.LegacyTiocsti = () => [0x31, 0x0a], AttachRuleChecks.TiocstiRefusal),
            ("terminal", _ => AttachRuleChecks.Terminal = _ => null, AttachRuleChecks.NoTerminalRefusal),
            ("foreground", s => s.Terminal.Foreground = false, AttachRuleChecks.ForegroundRefusal),
            // Brief B3d (#171), D6 (owner-sanctioned 2026-12-09): the rules file at 10 and ptrace at 11, before the chains.
            ("rules", _ => DetectionRulesFile.Location = RulesSeams.Fake(new FakeRulesFileSystem().WithFile("[]")),
                DetectionRulesFile.Refusal($"{FakeRulesFileSystem.RulesPath}: the top level must be a JSON object")),
            ("ptrace", _ =>
            {
                DetectionRulesFile.Location = RulesSeams.Fake(new FakeRulesFileSystem().WithFile("{\"attach_ptrace_check\": \"refuse\"}"));
                AttachRuleChecks.PtraceScope = () => [0x30, 0x0a];
            }, AttachRuleChecks.PtraceRefusal),
            // Brief B3d (#171), D4 (owner-sanctioned 2026-12-09): the matched terminal's own refusal.
            ("chains", s => s.Table = FakeProcessTable.Clean().With(900, 1, environ: "TMUX=x\0"), AttachRuleChecks.TerminalRefusal("tmux")),
            ("flags", _ => AttachRuleChecks.Architecture = () => Architecture.Wasm, AttachRuleChecks.ArchitectureRefusal),
        };
        for (var i = 0; i < steps.Length; i++)
        {
            using var s = new AttachSeams(Location());
            var asked = new List<string>();
            var tiocsti = AttachRuleChecks.LegacyTiocsti;
            var escalated = AttachRuleChecks.SudoEscalated;
            var invoking = AttachRuleChecks.InvokingUid;
            var terminal = AttachRuleChecks.Terminal;
            var architecture = AttachRuleChecks.Architecture;
            steps[i].Fail(s);
            var (t2, e2, i2, term2, a2) = (AttachRuleChecks.LegacyTiocsti, AttachRuleChecks.SudoEscalated, AttachRuleChecks.InvokingUid,
                AttachRuleChecks.Terminal, AttachRuleChecks.Architecture);
            AttachRuleChecks.LegacyTiocsti = () => { asked.Add("tiocsti"); return t2(); };
            AttachRuleChecks.SudoEscalated = c => { asked.Add("escalated"); return e2(c); };
            AttachRuleChecks.InvokingUid = c => { asked.Add("invoking"); return i2(c); };
            AttachRuleChecks.Terminal = c => { asked.Add("terminal"); return term2(c); };
            AttachRuleChecks.Architecture = () => { asked.Add("flags"); return a2(); };
            var error = steps[i].Name == "grammar" ? Check("add", "nope") : Check();
            Assert.True(error is not null && error.Message == steps[i].Expected, $"step {steps[i].Name}");
            foreach (var later in steps.Skip(i + 1).Select(x => x.Name).Where(n => n is "tiocsti" or "escalated" or "invoking" or "terminal" or "flags"))
                Assert.False(asked.Contains(later), $"step {steps[i].Name}: {later} was asked");
            if (i < 9)
                Assert.True(s.Table.Reads == 0 && !s.Table.SelfAsked, $"step {steps[i].Name}: the process table was read");
            if (steps[i].Name is "grammar")
                Assert.Equal(0, s.Calls.Calls);
        }
    }

    [Fact]
    public void Windows()
    {
        using var s = new AttachSeams(Location(ProcessHardening.Platform.Windows));
        var asked = false;
        AttachRuleChecks.Terminal = _ => { asked = true; return null; };
        AttachRuleChecks.SudoEscalated = _ => { asked = true; return true; };
        AttachRuleChecks.InvokingUid = _ => { asked = true; return 0; };
        AttachRuleChecks.LegacyTiocsti = () => { asked = true; return null; };
        AttachRuleChecks.Architecture = () => { asked = true; return Architecture.X64; };
        var c = _machine.Context(new FakeConsole(""), ["extract"]);
        var storage = false;
        var guarded = new CommandContext(c.Console, c.Env, () => { storage = true; return c.Storage; }, c.YubiKeys, c.Unlocker, c.TestKey,
            c.SudoBypass);
        var error = Assert.Throws<TswapException>(() => AttachRuleChecks.Check(guarded, "add", [L]));
        Assert.Equal(ExtractCommand.WindowsRefusal, error.Message);
        Assert.False(asked || storage);
        Assert.True(s.Table.Reads == 0 && s.Calls.Calls == 0, "nothing read");
    }

    [Fact]
    public void MacOs()
    {
        using var s = new AttachSeams(Location(ProcessHardening.Platform.MacOs));
        Assert.Equal(AttachRuleChecks.MacOsRefusal, Check()!.Message);
        Assert.True(s.Table.Reads == 0 && s.Calls.Calls == 0 && s.Terminal.Opens == 0, "nothing else asked");
    }

    [Fact]
    public void R5_Each()
    {
        var rows = new (FakeNamespaceCalls Calls, string Expected)[]
        {
            (new FakeNamespaceCalls { OpenErrno = 38 }, ExtractCommand.KernelRefusal),
            (FakeNamespaceCalls.ForeignUser(), ExtractCommand.ForeignNamespaceRefusal),
            (new FakeNamespaceCalls { OpenErrno = 1 }, AttachRuleChecks.IncompleteRefusal),
            (new FakeNamespaceCalls { MountInode = 0xF0000002 }, AttachRuleChecks.MountRefusal),
        };
        foreach (var (calls, expected) in rows)
        {
            using var s = new AttachSeams(Location());
            s.Probe(calls);
            Assert.Equal(expected, Check()!.Message);
        }
        Assert.Equal("rule add|move attach-setting need tswap to prove this is the system's own namespaces, and "
            + NamespaceProbe.CatchAllReason + ". Nothing was read or written.", AttachRuleChecks.IncompleteRefusal);
    }

    [Fact]
    public void RootShell()
    {
        using var s = new AttachSeams(Location());
        AttachRuleChecks.SudoEscalated = _ => false;
        Assert.Equal(AttachRuleChecks.SudoUserRefusal, Check()!.Message);
    }

    [Fact]
    public void NoInvokingUser()
    {
        using var s = new AttachSeams(Location());
        AttachRuleChecks.InvokingUid = _ => null;
        Assert.Equal(AttachRuleChecks.NoInvokingUserRefusal, Check()!.Message);
    }

    [UnixNonRootFact("RequireSudo lets root through, so its refusal can only be seen as a user")]
    public void RequireSudo_VerbName()
    {
        using var s = new AttachSeams(Location());
        _machine.Sudo = false;
        var add = Check("add")!.Message;
        var move = Check("move", L, "/srv/b/config.yaml#auth.token_url@1")!.Message;
        Assert.Contains("'extract rule add' command requires", add);
        Assert.Contains("'extract rule move' command requires", move);
    }

    public static TheoryData<string?> TiocstiBytes() => new("0a30", "310a", "30", "300a300a", "20300a", null);

    [Theory]
    [MemberData(nameof(TiocstiBytes))]
    public void Tiocsti(string? hex)
    {
        using var s = new AttachSeams(Location());
        AttachRuleChecks.LegacyTiocsti = () => hex is null ? null : Convert.FromHexString(hex);
        Assert.Equal(AttachRuleChecks.TiocstiRefusal, Check()!.Message);
    }

    [Fact]
    public void Tiocsti_Zero_Passes()
    {
        using var s = new AttachSeams(Location());
        AttachRuleChecks.LegacyTiocsti = () => [0x30, 0x0a];
        Assert.Null(Check());
    }

    [Fact]
    public void NoTerminal()
    {
        using var s = new AttachSeams(Location());
        AttachRuleChecks.Terminal = _ => null;
        Assert.Equal(AttachRuleChecks.NoTerminalRefusal, Check()!.Message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(null)]
    public void Background_Early(bool? foreground)
    {
        using var s = new AttachSeams(Location());
        s.Terminal.Foreground = foreground;
        Assert.Equal(AttachRuleChecks.ForegroundRefusal, Check()!.Message);
        Assert.True(s.Table.Reads == 0 && !s.Table.SelfAsked, "no process read");
        Assert.Equal(1, s.Terminal.Disposals); // the terminal is closed on a refusal
    }

    /// <summary>B3c's rows (every input kept); brief B3d (#171), D4: each with the D3 name whose refusal it gives.</summary>
    public static TheoryData<string, string, string> Markers()
    {
        var data = new TheoryData<string, string, string>();
        foreach (var (environ, name) in new[]
                 {
                     ("TMUX=\0", "tmux"), ("TMUX\0", "tmux"), ("STY=x\0", "screen"), ("ZELLIJ=0\0", "zellij"), ("TERM_PROGRAM=vscode\0", "vscode"),
                     ("TERM_PROGRAM=VSCode\0", "vscode"), ("TERMINAL_EMULATOR=JetBrains-JediTerm\0", "jetbrains"),
                     ("TERM_PROGRAM=x\0TERM_PROGRAM=vscode\0", "vscode"), ("KITTY_WINDOW_ID=1\0", "kitty"), ("KITTY_PID=9\0", "kitty"),
                     ("KITTY_LISTEN_ON=unix:/tmp/k\0", "kitty"), ("KITTY_PUBLIC_KEY=x\0", "kitty"), ("WEZTERM_PANE=0\0", "wezterm"),
                     ("KONSOLE_DBUS_SERVICE=:1.2\0", "konsole"), ("KONSOLE_DBUS_SESSION=/Sessions/1\0", "konsole"),
                     ("NVIM=/run/user/1/nvim.1.0\0", "neovim"), ("NVIM_LISTEN_ADDRESS=/tmp/n\0", "neovim"), ("VIM_TERMINAL=901\0", "vim"),
                     ("INSIDE_EMACS=29.1,comint\0", "emacs"), ("WEZTERM_UNIX_SOCKET=/run/w\0", "wezterm"), ("KONSOLE_VERSION=241202\0", "konsole"),
                     ("KONSOLE_DBUS_WINDOW=/Windows/1\0", "konsole"), ("ZELLIJ_SESSION_NAME=s\0", "zellij"), ("ZELLIJ_SESSION_ID=1\0", "zellij"),
                     ("ZELLIJ_SOCKET_DIR=/tmp/z\0", "zellij"), ("ABDUCO_SESSION=a\0", "abduco"), ("ABDUCO_SOCKET=/tmp/a\0", "abduco"),
                     ("NVIM\0", "neovim"),
                 })
            data.Add("bash", "PATH=/usr/bin\0" + environ, name);
        foreach (var (comm, name) in new[]
                 {
                     ("tmux: server", "tmux"), ("SCREEN", "screen"), ("zellij", "zellij"), ("dtach", "dtach"), ("abduco", "abduco"), ("kitty", "kitty"),
                     ("konsole", "konsole"), ("wezterm-gui", "wezterm"), ("wezterm-mux-ser", "wezterm"), ("nvim", "neovim"), ("vim", "vim"),
                     ("gvim", "vim"), ("emacs", "emacs"), ("emacs-29.4", "emacs"), ("Kitty", "kitty"),
                     // Controller ruling 2026-12-08 on the fact check: the names these programs really run under.
                     ("tmux: client", "tmux"), ("screen", "screen"), ("emacs-pgtk", "emacs"), ("emacs-31.1-gtk+", "emacs"), ("emacs-nox", "emacs"),
                     ("emacs-gtk", "emacs"), ("vim.basic", "vim"), ("vim.gtk3", "vim"),
                 })
            data.Add(comm, "PATH=/usr/bin\0", name);
        return data;
    }

    [Theory]
    [MemberData(nameof(Markers))]
    public void Chain_EachMarker(string comm, string environ, string name)
    {
        using var s = new AttachSeams(Location());
        s.Table = new FakeProcessTable().With(Environment.ProcessId, 900).With(900, 1, comm, environ).With(1, 0, "systemd");
        s.Terminal.Session = 1; // the session chain is PID 1 alone: only the own chain can see the marker
        Assert.Equal(AttachRuleChecks.TerminalRefusal(name), Check()!.Message); // brief B3d (#171), D4: owner-sanctioned 2026-12-09
    }

    [Fact]
    public void Chain_SessionOnly()
    {
        using var s = new AttachSeams(Location());
        s.Table = new FakeProcessTable().With(Environment.ProcessId, 1).With(1, 0, "systemd").With(700, 600).With(600, 1, "bash", "TERM_PROGRAM=vscode\0");
        s.Terminal.Session = 700;
        Assert.Equal(AttachRuleChecks.TerminalRefusal("vscode"), Check()!.Message); // brief B3d (#171), D4: owner-sanctioned 2026-12-09
    }

    [Fact]
    public void Chain_UsePty_Overlap()
    {
        using var s = new AttachSeams(Location());
        s.Table = new FakeProcessTable().With(Environment.ProcessId, 820).With(820, 810, "sudo").With(810, 800, "sudo")
            .With(800, 1, "bash", "TMUX=x\0").With(1, 0, "systemd");
        s.Terminal.Session = 820;
        Assert.Equal(AttachRuleChecks.TerminalRefusal("tmux"), Check()!.Message); // brief B3d (#171), D4: owner-sanctioned 2026-12-09
    }

    [Fact]
    public void Chain_Clean()
    {
        using var s = new AttachSeams(Location());
        s.Table = new FakeProcessTable().With(Environment.ProcessId, 900)
            .With(900, 1, "bash", "TERM_PROGRAM=gnome-terminal\0TMUXX=1\0XTMUX=1\0NVIM_APPNAME=x\0KITTY=1\0kitty_window_id=1\0INSIDE_EMACSX=1\0")
            .With(1, 0, "systemd");
        Assert.Null(Check());
    }

    [Fact]
    public void Chain_Unreadable()
    {
        var self = Environment.ProcessId;
        var rows = new (string Name, Action<AttachSeams> Setup)[]
        {
            ("ancestor", s => s.Table = new FakeProcessTable().With(self, 900).With(900, 800).With(800, 1, environ: null).With(1, 0)),
            ("zero-environ", s => s.Table = new FakeProcessTable().With(self, 900).With(900, 1, environ: "").With(1, 0)),
            ("no-session", s => s.Terminal.Session = null),
            ("leader-gone", s => s.Terminal.Session = 777),
            ("self-stat", s => s.Table.Self = self + 1),
            ("loop", s => s.Table = new FakeProcessTable().With(self, 900).With(900, 900)),
        };
        foreach (var (name, setup) in rows)
        {
            using var s = new AttachSeams(Location());
            setup(s);
            var error = Check();
            Assert.True(error?.Message == AttachRuleChecks.ChainUnreadableRefusal, name);
        }
    }

    [Fact]
    public void Chain_NoValueKept()
    {
        const string Stored = "Zq9-stored-value-in-env";
        foreach (var marked in new[] { false, true })
        {
            using var s = new AttachSeams(Location());
            s.Table = new FakeProcessTable().With(Environment.ProcessId, 900)
                .With(900, 1, "bash", $"SECRET={Stored}\0" + (marked ? "TMUX=1\0" : "")).With(1, 0);
            var error = Check();
            Assert.True(error is null != marked, $"marked {marked}");
            TextAssert.Lacks(error?.Message ?? "", Stored);
            Assert.True(s.Table.Handed.Count > 0 && s.Table.Handed.All(f => f.Environ.All(b => b == 0)), $"marked {marked}: environ zeroed");
        }
    }

    [LinuxFact]
    public void RealTable_OwnChild()
    {
        var psi = new ProcessStartInfo("sleep", "30") { UseShellExecute = false };
        psi.Environment["TMUX"] = "t";
        using var child = Process.Start(psi)!;
        try
        {
            // A child that has only just been started can still have an empty environ, which the table rightly calls
            // unreadable; it has one within moments.
            ProcessFacts? facts = null;
            Assert.True(SpinWait.SpinUntil(() => (facts = new LinuxProcessTable().Read(child.Id)) is not null, TimeSpan.FromSeconds(10)),
                "the child's facts stayed unreadable");
            Assert.Equal(Environment.ProcessId, facts!.ParentPid);
            Assert.True(AttachRuleChecks.Marked(facts), "TMUX found in the child's environ");
        }
        finally
        {
            child.Kill();
            child.WaitForExit(TimeSpan.FromSeconds(10));
        }
    }

    [LinuxFact]
    public void RealTable_SelfPid()
    {
        Assert.Equal(Environment.ProcessId, new LinuxProcessTable().SelfPid());
    }

    [Fact]
    public void RealTable_UnknownProcessor_RefusesWithArchitectureText()
    {
        // Review r1 (GLM Minor 3): the real table opens nothing on a processor whose flags aren't known, and the command says
        // why (ArchitectureRefusal, as the docs give it), not that the processes couldn't be read.
        using var s = new AttachSeams(Location());
        s.Table = new FakeProcessTable();
        AttachRuleChecks.Processes = new LinuxProcessTable(architecture: () => Architecture.RiscV64);
        Assert.Equal(AttachRuleChecks.ArchitectureRefusal, Check()!.Message);
    }

    [Fact]
    public void Stat_ParentAfterLastParen()
    {
        Assert.Equal(77, LinuxProcessTable.ParseParent(Encoding.ASCII.GetBytes("1234 (a) b (c)) S 77 1234 1234 0 -1")));
        Assert.Equal(78, LinuxProcessTable.ParseParent(Encoding.ASCII.GetBytes("1234 (sp ace) S 78 1 1 0")));
        Assert.Null(LinuxProcessTable.ParseParent(Encoding.ASCII.GetBytes("1234 (x) S +78 1")));
        Assert.Null(LinuxProcessTable.ParseParent(Encoding.ASCII.GetBytes("1234 x S 78")));
    }

    [Fact]
    public void Comm_16Bytes()
    {
        var sixteen = Encoding.ASCII.GetBytes("abcdefghijklmnop");
        Assert.Equal(sixteen, LinuxProcessTable.ParseComm([.. sixteen, 0x0a]));
        Assert.Null(LinuxProcessTable.ParseComm([.. sixteen, (byte)'q', 0x0a]));
    }

    [LinuxFact]
    public void RealTable_ZeroEnviron()
    {
        var dir = Directory.CreateTempSubdirectory("tswap-proc-").FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, "stat"), "4321 (bash) S 1 4321 4321 0");
            File.WriteAllText(Path.Combine(dir, "comm"), "bash\n");
            File.WriteAllBytes(Path.Combine(dir, "environ"), []);
            var table = new LinuxProcessTable((_, name, max) => File.ReadAllBytes(Path.Combine(dir, name)) is var b && b.Length <= max ? b : null);
            Assert.Null(table.Read(4321));
            File.WriteAllText(Path.Combine(dir, "environ"), "PATH=/usr/bin\0");
            Assert.Equal(1, table.Read(4321)?.ParentPid); // the same reader with a non-empty environ reads
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void ProcessFacts_ToString_PrintsThePidOnly()
    {
        var facts = new ProcessFacts(12, 1, "tmux"u8.ToArray(), "TMUX=secret\0"u8.ToArray());
        Assert.Equal("ProcessFacts(12)", facts.ToString());
    }

    [Fact]
    public void DebugSwitch_ReleaseHasNone()
    {
        var root = RepoRoot();
        string[] names =
        [
            "TSWAP_TEST_ATTACH_CHECKS", "TSWAP_TEST_ATTACH_TERMINAL", "TSWAP_TEST_RULES_PATH", "UseTestLocation", "UseTestProof",
            "RealYamaReadForbidden", // brief B3d (#171), D2 (input only)
        ];
        var found = new HashSet<string>();
        foreach (var file in ProductSource.Files(root))
        {
            var depth = new Stack<bool>(); // true: inside #if DEBUG
            var lineNo = 0;
            foreach (var line in File.ReadLines(file))
            {
                lineNo++;
                var t = line.Trim();
                if (t.StartsWith("#if", StringComparison.Ordinal))
                    depth.Push(Regex.IsMatch(t, @"^#if\s+DEBUG\s*$"));
                else if (t.StartsWith("#endif", StringComparison.Ordinal) && depth.Count > 0)
                    depth.Pop();
                else if (t.StartsWith("#else", StringComparison.Ordinal) && depth.Count > 0)
                    depth.Push(!depth.Pop() && false);
                foreach (var name in names.Where(n => line.Contains(n, StringComparison.Ordinal)))
                {
                    found.Add(name);
                    Assert.True(depth.Contains(true), $"{Path.GetRelativePath(root, file)}:{lineNo} names {name} outside #if DEBUG");
                }
            }
        }
        Assert.Equal(names.Order(), found.Order()); // each exists, so the test can't pass on a rename
    }

    /// <summary>#549: a process that was killed and not yet reaped still has its /proc folder, but no environ: unreadable.</summary>
    [LinuxFact]
    public void RealTable_KilledUnreapedChild_Unreadable()
    {
        // The shell starts a child, prints its pid and becomes a sleep, which never reaps it.
        var psi = new ProcessStartInfo("/bin/sh") { UseShellExecute = false, RedirectStandardOutput = true };
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("sleep 30 & echo $!; exec sleep 30");
        psi.Environment["TMUX"] = "t"; // an empty environ reads as unreadable too
        using var parent = Process.Start(psi)!;
        try
        {
            var pid = int.Parse(parent.StandardOutput.ReadLine()!, System.Globalization.CultureInfo.InvariantCulture);
            var wait = TimeSpan.FromSeconds(10);
            Assert.True(SpinWait.SpinUntil(() => File.ReadAllText($"/proc/{parent.Id}/comm") == "sleep\n", wait), "the shell never became sleep");
            Assert.True(SpinWait.SpinUntil(() => new LinuxProcessTable().Read(pid) is not null, wait), "the live child stayed unreadable");
            using (var child = Process.GetProcessById(pid))
                child.Kill();
            Assert.True(SpinWait.SpinUntil(() => File.ReadAllText($"/proc/{pid}/stat").Contains(") Z ", StringComparison.Ordinal), wait),
                "the killed child never became a zombie");

            Assert.Null(new LinuxProcessTable().Read(pid));
        }
        finally
        {
            if (!parent.HasExited)
                parent.Kill();
            parent.WaitForExit(TimeSpan.FromSeconds(10));
        }
    }

    [Fact]
    public void TestMode_NoContextTerminal()
    {
        using var scope = AttachRuleChecks.Scope();
        using var rules = new RulesSeams(DetectionRulesFile.Location, NamespaceProbe.Calls);
        foreach (var checks in new[] { false, true })
        {
            CommandContext? seen = null;
            CliHost.ContextObserverForTests = c => seen = c;
            try
            {
                var env = new Dictionary<string, string>
                {
                    ["TSWAP_TEST_KEY"] = Convert.ToHexString(new byte[32]), ["TSWAP_CONFIG_DIR"] = _machine.Dir,
                };
                if (checks)
                    env["TSWAP_TEST_ATTACH_CHECKS"] = "1";
                CliHost.Run(["names"], new FakeConsole(""), n => env.GetValueOrDefault(n), isPrivileged: false, processPath: "/usr/local/bin/tswap");
            }
            finally
            {
                CliHost.ContextObserverForTests = null;
            }
            Assert.NotNull(seen);
            Assert.Null(seen.Terminal);
        }
    }

    private static string RepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "TokenSwap.slnx")))
                return dir.FullName;
        throw new InvalidOperationException("TokenSwap.slnx not found above " + AppContext.BaseDirectory);
    }
}
