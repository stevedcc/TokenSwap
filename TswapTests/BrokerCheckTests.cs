using System.Text.Json;
using System.Text.Json.Nodes;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Broker;
using TswapCore.Broker.SshAgent;
using TswapCore.Broker.Templates;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T70: <c>tswap broker check</c> says, read-only, whether <c>broker serve</c> would start with <c>broker.json</c>,
/// in serve's own words: the verdict agrees with serve's start checks (T1), every problem is named in Validate's order (T2),
/// nothing is written, locked or unlocked (T4), and only the vault user may run it (T5).
/// </summary>
[Collection(StaticSeamCollection.Name)]
[System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
public sealed class BrokerCheckTests : IDisposable
{
    private const string Templates = "templates are Linux only (bwrap)";

    /// <summary>Every container fact true, so a <c>container</c> socket passes <c>StartRefusal</c>.</summary>
    internal static readonly BrokerContainerHost AllFacts = new()
    {
        IsLinux = () => true,
        PeerPidfdAvailable = () => true,
        ReadOwnCgroup = () => "0::/a.service\n"u8.ToArray(),
        SelinuxEnabled = () => true,
    };

    private readonly FleetMachine _m = new("bk-check") { Sudo = false };
    private readonly string _scratch;

    public BrokerCheckTests()
    {
        BrokerCommand.Ownership = new AgentOwnership(privileged: false);
        BrokerCommand.ContainerHost = AllFacts;
        var root = Path.Combine(Path.GetTempPath(), "tswap-bkcheck-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(root);
        _scratch = OperatingSystem.IsWindows() ? root : BrokerNative.RealPath(root) ?? root;
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(_scratch, (UnixFileMode)0b111_101_101);
        Directory.CreateDirectory(Work);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(Work, (UnixFileMode)0b111_101_101);
    }

    public void Dispose()
    {
        BrokerCommand.ResetSeamsForTests();
        _m.Dispose();
        if (Directory.Exists(_scratch))
            Directory.Delete(_scratch, true);
    }

    /// <summary>A folder outside the machine's (protected) config folder that a template may bind.</summary>
    private string Work => Path.Combine(_scratch, "work");

    private string BrokerJson => BrokerConfigFile.PathIn(_m.Dir);

    // ------------------------------------------------------------------ files

    /// <summary>V1: route <c>good</c>, template <c>deploy</c>, socket <c>lane1</c> allowing both.</summary>
    internal static JsonObject V1() => JsonNode.Parse("""
        {
          "version": 1,
          "socket_dir": "/run/tswap-broker",
          "sockets": [ { "name": "lane1", "uid_only": true, "uids": ["100999"], "routes": ["good"], "templates": ["deploy"] } ],
          "routes": [ { "name": "good", "upstream": "https://a.example", "auth": { "type": "bearer", "secret": "{{api-key}}" }, "path": "" } ],
          "templates": [ { "name": "deploy", "argv": ["/usr/bin/git", "push", "origin", "{branch}"], "args": { "branch": { "pattern": "brief/[a-z0-9-]+" } } } ]
        }
        """)!.AsObject();

    /// <summary>V1 without its template, and <c>lane1</c> without <c>templates</c> (loads on macOS too).</summary>
    internal static JsonObject V1NoTemplate()
    {
        var o = V1();
        o.Remove("templates");
        Lane1(o).Remove("templates");
        return o;
    }

    private static JsonObject Lane1(JsonObject o) => o["sockets"]![0]!.AsObject();

    private static JsonObject Deploy(JsonObject o) => o["templates"]![0]!.AsObject();

    /// <summary>A template argv with exactly its placeholders declared (pattern <c>[a-z0-9./-]+</c>).</summary>
    internal static void SetArgv(JsonObject template, params string[] argv)
    {
        template["argv"] = new JsonArray([.. argv.Select(a => (JsonNode)JsonValue.Create(a)!)]);
        var args = new JsonObject();
        foreach (var name in argv.Skip(1).SelectMany(a => System.Text.RegularExpressions.Regex.Matches(a, @"\{([a-z0-9_-]+)\}").Select(m => m.Groups[1].Value)).Distinct())
            args[name] = new JsonObject { ["pattern"] = "[a-z0-9./-]+" };
        template["args"] = args;
    }

    private static readonly string[] R1Argv = ["/usr/bin/timeout", "5", "{prog}", "./x"];
    private static readonly string[] I1Argv = ["/bin/bash", "{script}"];
    private static readonly string[] I3Argv = ["/usr/bin/python3", "-m", "{mod}"];
    private static readonly string Fingerprint = "SHA256:" + new string('A', 43);

    private void Write(string text, UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite)
    {
        File.WriteAllText(BrokerJson, text);
        File.SetUnixFileMode(BrokerJson, mode);
    }

    private void Write(JsonObject o) => Write(o.ToJsonString());

    /// <summary>Writes the file of a T1 row into the machine's folder (and sets the container seam it names).</summary>
    private void Arrange(string row)
    {
        var o = V1();
        switch (row)
        {
            case "V1":
                break;
            case "V2":
                Lane1(o)["uids"] = new JsonArray("0");
                break;
            case "V3":
                SetArgv(Deploy(o), R1Argv);
                break;
            case "V4":
                SetArgv(Deploy(o), I1Argv);
                break;
            case "V5":
                SetArgv(Deploy(o), I3Argv);
                break;
            case "V6":
                Write("{ \"version\": 1, ");
                return;
            case "V7":
                Write("");
                return;
            case "V7b":
                Write("null");
                return;
            case "V8":
                return;
            case "V9":
                Write(o);
                File.SetUnixFileMode(BrokerJson, UnixFileMode.None);
                return;
            case "V10":
                Write(o);
                File.SetUnixFileMode(BrokerJson, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupWrite);
                return;
            case "V11":
            {
                var target = Path.Combine(_scratch, "v1.json");
                File.WriteAllText(target, o.ToJsonString());
                File.SetUnixFileMode(target, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                File.CreateSymbolicLink(BrokerJson, target);
                return;
            }
            case "V12":
                o["version"] = 2;
                break;
            case "V13":
                Lane1(o).Remove("uid_only");
                break;
            case "V14":
                o["bwrap_path"] = "bwrap";
                break;
            case "V15":
                o.Remove("socket_dir");
                break;
            case "V16":
                o["templates"]!.AsArray().Add(Deploy(o).DeepClone());
                break;
            case "V17":
                o["extra"] = 1;
                break;
            case "V18":
                o["sockets"] = new JsonArray();
                break;
            case "V19":
                Lane1(o).Remove("uid_only");
                Lane1(o)["container"] = new JsonObject { ["cgroup"] = "/system.slice/lane1.service" };
                BrokerCommand.ContainerHost = AllFacts with { IsLinux = () => false };
                break;
            case "V20":
                o["ssh_keys"] = new JsonArray(
                    new JsonObject { ["name"] = "a", ["secret"] = "deploy-key", ["allowed_host_keys"] = new JsonArray(Fingerprint) },
                    new JsonObject { ["name"] = "b", ["secret"] = "deploy-key", ["allowed_host_keys"] = new JsonArray(Fingerprint) });
                break;
            case "V21":
            {
                var keys = new JsonArray();
                var names = new JsonArray();
                for (var i = 0; i <= 64; i++)
                {
                    keys.Add(new JsonObject { ["name"] = $"k{i}", ["secret"] = $"s{i}", ["allowed_host_keys"] = new JsonArray(Fingerprint) });
                    names.Add($"k{i}");
                }
                o["ssh_keys"] = keys;
                Lane1(o)["ssh_keys"] = names;
                break;
            }
            case "V22":
                Deploy(o)["binds"] = new JsonArray(new JsonObject { ["path"] = Path.Combine(_scratch, "missing") });
                break;
            case "V23":
                Deploy(o)["binds"] = new JsonArray(new JsonObject { ["path"] = Work });
                Deploy(o)["cwd"] = "/tmp";
                break;
            case "V24":
                Lane1(o)["templates"] = new JsonArray("deploy", "nope");
                break;
            default:
                throw new ArgumentException($"no file for row {row}");
        }
        Write(o);
    }

    /// <summary>D3's "yes" rows, as serve runs them: null when serve would start, else its message.</summary>
    private static string? ServeVerdict(string dir)
    {
        BrokerPolicy policy;
        try
        {
            policy = BrokerConfigFile.Load(DirectoryOwnerMatcher.Default, dir, host: BrokerHostContext.ForVault(dir, null));
            if (policy.SshKeys.Count > 0)
                SshAgentKeyLoader.Validate(policy);
        }
        catch (TswapException ex)
        {
            return ex.Message;
        }
        if (policy.Sockets.Count == 0)
            return BrokerServer.NoSocketsText;
        return BrokerCommand.ContainerHost.StartRefusal(policy);
    }

    private static string Line(string s) => Validation.TerminalSafe(s).Replace("\r\n", " ").Replace('\n', ' ');

    /// <summary>The problem lines of a refused report (two spaces in), without the indent.</summary>
    private static List<string> ProblemLines(string output) =>
        [.. output.Split('\n').Where(l => l.StartsWith("  ", StringComparison.Ordinal)).Select(l => l[2..])];

    private void AssertAgreesWithServe(string row, int exit, string fragment)
    {
        if (row == "V9" && Environment.IsPrivilegedProcess)
            return; // root reads a 0000 file
        Arrange(row);

        var (code, stdout, stderr) = _m.Run("", "broker", "check");

        var serve = ServeVerdict(_m.Dir);
        Assert.True(exit == code, $"row {row}: exit {code}, expected {exit}; stdout: {stdout} stderr: {stderr}");
        Assert.Equal(code == 0, serve is null);
        if (serve is not null)
            Assert.Contains(Line(serve), ProblemLines(stdout));
        Assert.Contains(fragment.Replace("<path>", BrokerJson), stdout);
    }

    // ------------------------------------------------------------------ T1, the verdict

    [UnixTheory("the broker is Unix only")]
    [InlineData("V6", 1, "broker.json can't be read:")]
    [InlineData("V7", 1, "broker.json can't be read:")]
    [InlineData("V7b", 1, "broker.json is empty (null).")]
    [InlineData("V8", 1, "does not exist")]
    [InlineData("V17", 1, "broker.json can't be read:")]
    public void ACheck_SaysWhatServeWouldSay_FileUnreadable(string row, int exit, string fragment) =>
        AssertAgreesWithServe(row, exit, fragment);

    [LinuxTheory(Templates)]
    [InlineData("V1", 0, "broker.json loads: <path>")]
    [InlineData("V2", 0, "warning: socket lane1 admits uid 0")]
    [InlineData("V3", 1, "argv[2] ('{prog}') holds a placeholder")]
    [InlineData("V4", 1, "argv[1] ('{script}') holds a placeholder")]
    [InlineData("V5", 1, "argv[2] ('{mod}') holds a placeholder")]
    [InlineData("V9", 1, "can't be read:")]
    [InlineData("V10", 1, "is writable by group or others")]
    [InlineData("V11", 1, "is a symlink")]
    [InlineData("V12", 1, "version 2 is not supported")]
    [InlineData("V13", 1, "names no container")]
    [InlineData("V14", 1, "bwrap_path must be an absolute path")]
    [InlineData("V15", 1, "has sockets but no socket_dir")]
    [InlineData("V16", 1, "Template 'deploy' is defined twice.")]
    [InlineData("V18", 1, "broker.json defines no sockets")]
    [InlineData("V19", 1, "\"container\" needs Linux")]
    [InlineData("V20", 1, "Ssh keys 'a' and 'b' use the same secret 'deploy-key'")]
    [InlineData("V21", 1, "Socket 'lane1' lists 65 ssh keys; at most 64 are allowed.")]
    [InlineData("V22", 1, "does not exist (or can't be resolved)")]
    [InlineData("V23", 1, "must be inside one of the binds")]
    [InlineData("V24", 1, "Socket 'lane1' allows template 'nope', which is not defined.")]
    public void ACheck_SaysWhatServeWouldSay(string row, int exit, string fragment) =>
        AssertAgreesWithServe(row, exit, fragment);

    [LinuxFact(Templates)]
    public void ACheck_ContainerSocket_LoadsWhenThisHostCanCheckIt()
    {
        Arrange("V19");
        BrokerCommand.ContainerHost = AllFacts; // V19's control: the same file on a host with every fact

        var (code, stdout, stderr) = _m.Run("", "broker", "check");

        Assert.True(code == 0, $"stdout: {stdout} stderr: {stderr}");
        Assert.Null(ServeVerdict(_m.Dir));
        Assert.StartsWith($"broker.json loads: {BrokerJson}\n", stdout);
    }

    // ------------------------------------------------------------------ V25, another owner

    private sealed class OtherFileOwner(string file) : IUnixOwnership
    {
        private readonly UnixOwnership _real = new();
        public bool IsPrivileged => false;
        public uint EffectiveUid => _real.EffectiveUid;
        public (uint Uid, uint Gid)? GetOwner(string path) =>
            path == file && _real.GetOwner(path) is { } o ? (o.Uid + 1, o.Gid) : _real.GetOwner(path);
        public IDisposable ActAs(uint uid, uint gid, string path) => throw new InvalidOperationException("no switch expected");
    }

    [UnixFact("the broker is Unix only")]
    public void ACheck_RefusesABrokerJsonOfAnotherOwner_AsLoadDoes()
    {
        Write(V1());
        var fake = new OtherFileOwner(BrokerJson);
        var host = BrokerHostContext.ForVault(_m.Dir, null);

        var result = BrokerConfigFile.Check(DirectoryOwnerMatcher.Default, _m.Dir, host, AllFacts, fake);
        var load = Assert.Throws<BrokerConfigException>(() => BrokerConfigFile.Load(DirectoryOwnerMatcher.Default, _m.Dir, fake, host));

        Assert.False(result.Loads);
        Assert.Contains("not by the vault folder's owner", load.Message);
        Assert.Contains(load.Message, result.Problems);
    }

    // ------------------------------------------------------------------ T2, every problem

    private static JsonObject Named(JsonObject template, string name)
    {
        var copy = template.DeepClone().AsObject();
        copy["name"] = name;
        return copy;
    }

    /// <summary>The message <see cref="BrokerPolicy.Parse"/> throws for a file holding only <paramref name="member"/>'s one entry.</summary>
    private string AloneMessage(string member, JsonObject entry)
    {
        var file = new JsonObject
        {
            ["version"] = 1,
            ["sockets"] = new JsonArray(),
            ["routes"] = new JsonArray(),
            [member] = new JsonArray(entry.DeepClone()),
        };
        return Assert.Throws<BrokerConfigException>(() => BrokerPolicy.Parse(file.ToJsonString(), BrokerHostContext.ForVault(_m.Dir, null))).Message;
    }

    [LinuxFact(Templates)]
    public void ACheck_NamesEveryProblem_InServesWords()
    {
        var o = V1();
        var deploy = Deploy(o);
        var bad = o["routes"]![0]!.DeepClone().AsObject();
        bad["name"] = "bad";
        bad["upstream"] = "http://a.example";
        o["routes"]!.AsArray().Add(bad);
        var r1 = Named(deploy, "r1");
        SetArgv(r1, R1Argv);
        var i1 = Named(deploy, "i1");
        SetArgv(i1, I1Argv);
        var i3 = Named(deploy, "i3");
        SetArgv(i3, I3Argv);
        o["templates"] = new JsonArray(Named(deploy, "ok"), r1.DeepClone(), i1.DeepClone(), i3.DeepClone());
        var k = new JsonObject { ["name"] = "k", ["secret"] = "deploy-key", ["allowed_host_keys"] = new JsonArray("SHA256:x") };
        o["ssh_keys"] = new JsonArray(k.DeepClone());
        Lane1(o)["templates"] = new JsonArray("ok", "r1");
        Write(o);

        var (code, stdout, _) = _m.Run("", "broker", "check");

        Assert.Equal(1, code);
        var lines = ProblemLines(stdout);
        Assert.Equal(5, lines.Count);
        Assert.StartsWith("Route 'bad': the upstream must be an https:// URL (got 'http://'); ", lines[0]);
        Assert.Equal(Line(AloneMessage("templates", r1)), lines[1]);
        Assert.Equal(Line(AloneMessage("templates", i1)), lines[2]);
        Assert.Equal(Line(AloneMessage("templates", i3)), lines[3]);
        var keyMessage = AloneMessage("ssh_keys", k);
        Assert.StartsWith("Ssh key 'k': 'SHA256:x' is not a SHA256: fingerprint", keyMessage);
        Assert.Equal(Line(keyMessage), lines[4]);
        Assert.EndsWith("\n5 problems: 'tswap broker serve' would not start with this file.\n", stdout);
        Assert.DoesNotContain("which is not defined", stdout);
        Assert.DoesNotContain(lines, l => l.Contains("'ok'", StringComparison.Ordinal));
    }

    [LinuxFact(Templates)]
    public void ACheck_BwrapPathAndATemplate_BothNamed_InValidatesOrder()
    {
        var o = V1();
        o["bwrap_path"] = "bwrap";
        SetArgv(Deploy(o), R1Argv);
        Write(o);

        var (code, stdout, _) = _m.Run("", "broker", "check");

        Assert.Equal(1, code);
        var lines = ProblemLines(stdout);
        Assert.Equal(2, lines.Count);
        Assert.Contains("bwrap_path must be an absolute path", lines[0]);
        Assert.Contains("argv[2] ('{prog}') holds a placeholder", lines[1]);
    }

    // ------------------------------------------------------------------ T4, read-only and no vault

    /// <summary>Every entry under <paramref name="dir"/> (and the folder itself): path, type, length, mode, last write.</summary>
    private static List<string> Snapshot(string dir)
    {
        static string Of(FileSystemInfo i, string rel) =>
            $"{rel}|{(i.LinkTarget is not null ? "link" : i is DirectoryInfo ? "dir" : "file")}|{(i is FileInfo f ? f.Length : 0)}|{i.UnixFileMode}|{i.LastWriteTimeUtc.Ticks}";
        var root = new DirectoryInfo(dir);
        List<string> entries = [Of(root, ".")];
        entries.AddRange(root.EnumerateFileSystemInfos("*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 })
            .Select(i => Of(i, Path.GetRelativePath(dir, i.FullName))));
        entries.Sort(StringComparer.Ordinal);
        return entries;
    }

    [UnixFact("the broker is Unix only")]
    public void ACheck_WritesNothing_TakesNoLock_AndNeverUnlocks()
    {
        using var m = new FleetMachine("bk-check-ro", SimulatedYubiKeyService.WithKeys(11111111)) { Sudo = false };
        m.Ok("", "init", "--yubikey");
        var path = BrokerConfigFile.PathIn(m.Dir);
        File.WriteAllText(path, V1NoTemplate().ToJsonString());
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        m.Keys.PluggedIn = [];
        Assert.NotEqual(0, m.Run("", "names").Exit); // positive control: no unlock can happen now

        using (BrokerConfigFile.LockForEdit(DirectoryOwnerMatcher.Default, m.Dir))
        {
            var before = Snapshot(m.Dir);

            var (code, stdout, stderr) = m.Run("", "broker", "check");

            Assert.True(code == 0, $"stdout: {stdout} stderr: {stderr}");
            Assert.StartsWith("broker.json loads: ", stdout);
            Assert.DoesNotContain("holds no record-store vault", stdout + stderr);
            Assert.Equal(before, Snapshot(m.Dir));
        }

        using var fresh = new FleetMachine("bk-check-fresh") { Sudo = false };
        var freshBefore = Snapshot(fresh.Dir);

        var (freshCode, _, _) = fresh.Run("", "broker", "check");

        Assert.Equal(1, freshCode);
        Assert.Equal(freshBefore, Snapshot(fresh.Dir));
    }

    // ------------------------------------------------------------------ T5, T5b: only the vault user

    private sealed class FakeOwnership(bool privileged, uint euid) : IUnixOwnership
    {
        private readonly UnixOwnership _real = new();
        public bool IsPrivileged => privileged;
        public uint EffectiveUid => euid;
        public (uint Uid, uint Gid)? GetOwner(string path) => _real.GetOwner(path);
        public IDisposable ActAs(uint uid, uint gid, string path) => throw new InvalidOperationException("no switch expected");
    }

    private uint FolderOwner => new UnixOwnership().GetOwner(_m.Dir)!.Value.Uid;

    private string VaultUserOnly => $"Run 'tswap broker check' as the vault user ({BrokerNative.NameOf(FolderOwner)}), without sudo.";

    [UnixFact("the broker is Unix only")]
    public void ACheck_RefusesRoot()
    {
        Write(V1NoTemplate());
        BrokerCommand.Ownership = new FakeOwnership(privileged: true, euid: FolderOwner);

        var (code, stdout, stderr) = _m.Run("", "broker", "check");

        Assert.Equal(1, code);
        Assert.Contains(VaultUserOnly, stderr);
        Assert.Equal("", stdout);
    }

    [UnixFact("the broker is Unix only")]
    public void ACheck_RefusesAUserOtherThanTheVaultUser()
    {
        Write(V1NoTemplate());
        BrokerCommand.Ownership = new FakeOwnership(privileged: false, euid: new UnixOwnership().EffectiveUid + 1);

        var (code, stdout, stderr) = _m.Run("", "broker", "check");

        Assert.Equal(1, code);
        Assert.Contains(VaultUserOnly, stderr);
        Assert.Equal("", stdout);
    }

    // ------------------------------------------------------------------ T6, usage

    [UnixFact("the broker is Unix only")]
    public void ACheck_WithArguments_IsAUsageError()
    {
        Write(V1NoTemplate());

        var (code, stdout, stderr) = _m.Run("", "broker", "check", "extra");

        Assert.Equal(1, code);
        Assert.Contains("tswap broker check   (as the vault user", stderr);
        Assert.Equal("", stdout);
    }

    // ------------------------------------------------------------------ T7, escaping

    [UnixFact("the broker is Unix only")]
    public void CheckReport_EscapesEveryLine()
    {
        const string path = "/x/\u001b[2Jbroker.json";

        var refused = BrokerCommand.CheckReport(path, new BrokerCheckResult(false, ["a\u001b]8;;e\u0007b‮c\r\nd", "p2"], []), []);
        var loads = BrokerCommand.CheckReport(path, new BrokerCheckResult(true, [], ["w\nx"]), ["e‮"]);

        Assert.Equal("broker.json does not load: /x/?[2Jbroker.json\n  a?]8;;e?b?c d\n  p2\n2 problems: 'tswap broker serve' would not start with this file.\n", refused);
        Assert.Equal("broker.json loads: /x/?[2Jbroker.json\nwarning: w x\nwarning: e?\n", loads);
    }

    [UnixFact("the broker is Unix only")]
    public void ACheck_EscapesWhatTheFileSays()
    {
        var o = V1NoTemplate().ToJsonString();
        Write(o[..^1] + ",\"e\\u001b[2Jx\\u202e\":1}");

        var (code, stdout, stderr) = _m.Run("", "broker", "check");

        Assert.Equal(1, code);
        Assert.Contains("broker.json can't be read:", stdout);
        Assert.DoesNotContain('\u001b', stdout + stderr);
        Assert.DoesNotContain('‮', stdout + stderr);
    }

    // ------------------------------------------------------------------ T8, the fail-closed merge

    [Fact]
    public void Refused_PutsServesMessageFirst_UnlessAlreadyListed()
    {
        var a = BrokerCheckResult.Refused("s", ["a", "b"]);
        var b = BrokerCheckResult.Refused("a", ["a", "b"]);
        var c = BrokerCheckResult.Refused("s", []);

        Assert.Equal(["s", "a", "b"], a.Problems);
        Assert.Equal(["a", "b"], b.Problems);
        Assert.Equal(["s"], c.Problems);
        Assert.False(a.Loads || b.Loads || c.Loads);
    }

    // ------------------------------------------------------------------ T10, no record-store vault

    [UnixFact("the broker is Unix only")]
    public void ACheck_WithoutARecordStoreVault_Warns_AndJudgesTheFile()
    {
        Write(V1NoTemplate());

        var (code, stdout, stderr) = _m.Run("", "broker", "check");

        Assert.True(code == 0, $"stdout: {stdout} stderr: {stderr}");
        Assert.Contains($"warning: {_m.Dir} holds no record-store vault; 'tswap broker serve' refuses to start without one (broker check reads only broker.json).\n", stdout);
    }
}
