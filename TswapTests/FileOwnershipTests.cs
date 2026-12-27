using TswapCli;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// T5: run as root (sudo) on a folder owned by another user, tswap does its file work as that
/// folder's owner (<see cref="DirectoryOwnerMatcher"/>), so files come out owned by the vault's
/// user and nothing the user planted (a symlink to a root file) reaches root's rights. The
/// identity switch goes through <see cref="IUnixOwnership"/>; these tests fake it, so no real root
/// is needed. The fake can make a file readable only "as root" (outside an identity switch), which
/// is how the read-side tests tell a read as the user from a read as root.
/// </summary>
public class FileOwnershipTests : IDisposable
{
    private const uint UserUid = 1000;
    private const uint UserGid = 1001;
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "tswap-owner-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly string _rootsFile = Path.Combine(Path.GetTempPath(), "tswap-roots-" + Guid.NewGuid().ToString("N")[..8]);

    public FileOwnershipTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir))
            Directory.Delete(_dir, true);
        File.Delete(_rootsFile);
    }

    /// <summary>
    /// Fake Unix ownership: who we are, who owns every folder, and every identity switch asked
    /// for. <see cref="RootOnly"/> files are unreadable (mode 0000) while a switch is active, as a
    /// root-owned 0600 file is to the user.
    /// <para>Brief T12 extensions: <see cref="Owners"/> gives single folders another owner,
    /// <see cref="Current"/> is the identity switched to right now (what a call made inside a
    /// switch runs as), and <see cref="FailSwitchAt"/> fails one switch attempt by its number.</para>
    /// </summary>
    internal sealed class FakeOwnership(bool privileged, uint euid, uint dirUid = UserUid, uint dirGid = UserGid) : IUnixOwnership
    {
        private readonly Stack<(uint Uid, uint Gid, string Path)> _active = new();

        public List<(string Path, uint Uid, uint Gid)> Switches { get; } = [];
        public List<string> RootOnly { get; } = [];
        public bool IsPrivileged => privileged;
        public uint EffectiveUid => euid;
        public bool OwnerUnreadable { get; set; }
        /// <summary>
        /// T5's original knob: every switch fails with the <b>base</b> <see cref="TswapException"/>,
        /// as <see cref="UnixOwnership.ActAs"/> threw before T12's fix round 1. Kept only for T5's
        /// file-layer test, whose exact assertion it serves; it does NOT model today's switch failure
        /// (that is <see cref="OwnerSwitchException"/>, hard-stopped by <c>VaultUnlocker</c>): use
        /// <see cref="FailSwitchAt"/> for that.
        /// </summary>
        public bool LegacyBaseTypeSwitchFailure { get; set; }

        /// <summary>T12: owners of single folders (by full path), overriding the default owner.</summary>
        public Dictionary<string, (uint Uid, uint Gid)> Owners { get; } = [];

        /// <summary>T12: the identity of the switch active now, or null outside any switch.</summary>
        public (uint Uid, uint Gid)? Current => _active.TryPeek(out var top) ? (top.Uid, top.Gid) : null;

        /// <summary>T12: the path the active switch was asked for, or null outside any switch.</summary>
        public string? CurrentPath => _active.TryPeek(out var top) ? top.Path : null;

        /// <summary>T12: the number of switches asked for so far (failed ones included).</summary>
        public int SwitchAttempts { get; private set; }

        /// <summary>
        /// T12: the 0-based attempt number that fails, with <see cref="OwnerSwitchException"/> as the
        /// real <see cref="UnixOwnership.ActAs"/> throws (<see cref="LegacyBaseTypeSwitchFailure"/> keeps
        /// T5's base type for its existing test).
        /// </summary>
        public int? FailSwitchAt { get; set; }

        /// <summary>T12: how often an owner was read.</summary>
        public int OwnerReads { get; private set; }

        /// <summary>T12 round 2: the 0-based owner read that can't be read (null), as <see cref="OwnerUnreadable"/>.</summary>
        public int? FailOwnerReadAt { get; set; }

        public (uint Uid, uint Gid)? GetOwner(string path)
        {
            var read = OwnerReads++;
            if (OwnerUnreadable || FailOwnerReadAt == read)
                return null;
            return Owners.TryGetValue(Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)), out var owner) ? owner : (dirUid, dirGid);
        }

        public IDisposable ActAs(uint uid, uint gid, string path)
        {
            if (OperatingSystem.IsWindows())
                throw new PlatformNotSupportedException(); // never switched on Windows
            var attempt = SwitchAttempts++;
            if (LegacyBaseTypeSwitchFailure)
                throw new TswapException($"Could not switch to uid {uid} for {path}; nothing was done with it.");
            if (FailSwitchAt == attempt) // T12 fix round 1: the type UnixOwnership.ActAs throws
                throw new OwnerSwitchException($"Could not switch to uid {uid} for {path}; nothing was done with it.");
            Switches.Add((Path.GetFullPath(path), uid, gid));
            foreach (var file in RootOnly)
                File.SetUnixFileMode(file, UnixFileMode.None);
            _active.Push((uid, gid, Path.GetFullPath(path)));
            return new Restore(RootOnly, _active);
        }

        [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
        private sealed class Restore(List<string> rootOnly, Stack<(uint Uid, uint Gid, string Path)> active) : IDisposable
        {
            public void Dispose()
            {
                active.Pop();
                foreach (var file in rootOnly)
                    File.SetUnixFileMode(file, OwnerOnly);
            }
        }
    }

    private string P(string name) => Path.GetFullPath(Path.Combine(_dir, name));

    private static Config SampleConfig() => new([], "", TestTime.Fixed);

    private static FakeOwnership AsRoot() => new(privileged: true, euid: 0);

    /// <summary>A "root-owned" file the user must never read: readable only outside a switch.</summary>
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private void PlantRootsFile(FakeOwnership fake)
    {
        File.WriteAllText(_rootsFile, "root's secret");
        File.SetUnixFileMode(_rootsFile, OwnerOnly);
        fake.RootOnly.Add(_rootsFile);
    }

    [UnixFact("no identity switch on Windows")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void Privileged_IntoAnotherUsersFolder_ConfigSecretsAndBackupAreWrittenAsTheFoldersOwner_Mode0600()
    {
        var fake = AsRoot();
        // Brief T7 item 6: a write now narrows a wider config folder first (one more switch); this
        // test is about the writes, so its folder is 0700, as tswap creates it since T5.
        File.SetUnixFileMode(_dir, OwnerOnly | UnixFileMode.UserExecute);
        var storage = new Storage(_dir, new DirectoryOwnerMatcher(fake));

        storage.SaveConfig(SampleConfig());
        storage.SaveSecrets(new SecretsDb([]), RandomNumberGenerator.GetBytes(32));
        var backup = storage.BackupConfig();

        // Write config, write secrets, then the backup: read config, create the backup.
        Assert.Equal(
            [P("config.json"), P("secrets.json.enc"), P("config.json"), Path.GetFullPath(backup)],
            fake.Switches.Select(s => s.Path));
        Assert.All(fake.Switches, s => Assert.Equal((UserUid, UserGid), (s.Uid, s.Gid)));
        foreach (var file in new[] { P("config.json"), P("secrets.json.enc"), backup })
            Assert.Equal(OwnerOnly, File.GetUnixFileMode(file));
    }

    // T7 fix round 2 (MiMo F4): under sudo on macOS the vault folder is now
    // <home>/Library/Application Support/tswap. The T5 mechanism (DirectoryOwnerMatcher acts as the
    // owner of the nearest existing folder) is path-agnostic: a privileged init-style write there,
    // with the tswap folder not created yet, runs entirely as the home's owner, files 0600.
    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void Privileged_AtTheMacOSPath_WritesAsTheHomesOwner()
    {
        var home = Path.Combine(_dir, "Users", "alice");
        Directory.CreateDirectory(Path.Combine(home, "Library", "Application Support"));
        var configDir = CliEnvironment.ResolveConfigDir(
            name => name switch { "SUDO_USER" => "alice", "SUDO_UID" => "501", _ => null },
            _ => false, (_, _) => { }, TextWriter.Null, isPrivileged: true, getApplicationDataDir: () => "/var/root/Library/Application Support",
            lookupUser: name => name == "alice" ? new UnixPasswdEntry(501, home) : null, fileExists: _ => false, isMacOS: true);
        Assert.Equal(Path.Combine(home, "Library", "Application Support", "tswap"), configDir);
        var fake = AsRoot();
        var storage = new Storage(configDir, new DirectoryOwnerMatcher(fake));

        storage.SaveConfig(SampleConfig());
        storage.SaveSecrets(new SecretsDb([]), RandomNumberGenerator.GetBytes(32));

        Assert.NotEmpty(fake.Switches);
        Assert.All(fake.Switches, s => Assert.Equal((UserUid, UserGid), (s.Uid, s.Gid)));
        Assert.Contains(fake.Switches, s => s.Path == Path.Combine(configDir, "config.json"));
        Assert.Contains(fake.Switches, s => s.Path == Path.Combine(configDir, "secrets.json.enc"));
        foreach (var file in new[] { "config.json", "secrets.json.enc" })
            Assert.Equal(OwnerOnly, File.GetUnixFileMode(Path.Combine(configDir, file)));
        Assert.Equal(OwnerOnly | UnixFileMode.UserExecute, File.GetUnixFileMode(configDir));
    }

    // Brief T7 item 6: under sudo, a wider config folder and file are narrowed as the folder's owner.
    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void Privileged_AWideClassicVault_IsNarrowedAsTheFoldersOwner_BeforeTheWrite()
    {
        var fake = AsRoot();
        var warnings = new StringWriter();
        File.WriteAllText(P("config.json"), "{}");
        File.SetUnixFileMode(P("config.json"), OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        File.SetUnixFileMode(_dir, OwnerOnly | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        var storage = new Storage(_dir, new DirectoryOwnerMatcher(fake), warnings);

        storage.SaveConfig(SampleConfig());

        Assert.Equal([P(""), P("config.json"), P("config.json")], fake.Switches.Select(s => s.Path));
        Assert.All(fake.Switches, s => Assert.Equal((UserUid, UserGid), (s.Uid, s.Gid)));
        Assert.Equal(OwnerOnly | UnixFileMode.UserExecute, File.GetUnixFileMode(_dir));
        Assert.Equal(OwnerOnly, File.GetUnixFileMode(P("config.json")));
        Assert.Contains("tightened", warnings.ToString());
    }

    [Fact]
    public void Unprivileged_NoSwitchIsRequested()
    {
        var fake = new FakeOwnership(privileged: false, euid: UserUid + 5);
        var storage = new Storage(_dir, new DirectoryOwnerMatcher(fake));

        storage.SaveConfig(SampleConfig());
        storage.BackupConfig();

        Assert.Empty(fake.Switches);
    }

    [Fact]
    public void Privileged_IntoItsOwnFolder_NoSwitchIsRequested()
    {
        var fake = new FakeOwnership(privileged: true, euid: UserUid);
        var storage = new Storage(_dir, new DirectoryOwnerMatcher(fake));

        storage.SaveConfig(SampleConfig());

        Assert.Empty(fake.Switches);
    }

    [UnixFact("no identity switch on Windows")]
    public void SudoCommands_SlotMergeAndApprove_WriteConfigBackupAndTheirFilesAsTheFoldersOwner()
    {
        // The hardware test's bug: 'sudo tswap slot merge' left config.json and its backup root-owned.
        var keys = SimulatedYubiKeyService.WithKeys(11111111);
        keys.PluggedIn = [];
        using var router = new FleetMachine("router", keys) { Tpm = RandomNumberGenerator.GetBytes(32) };
        using var desktop = new FleetMachine("desktop", keys);
        router.Ok("", "init", "--tpm");
        keys.PluggedIn = [11111111];
        desktop.Ok("", "slot", "request", desktop.PathOf("request.json"));

        var fake = AsRoot();
        router.Ownership = new DirectoryOwnerMatcher(fake);
        router.Ok("", "slot", "approve", desktop.PathOf("request.json"), desktop.PathOf("approve.json"));
        var approvePaths = fake.Switches.Select(s => s.Path).ToList();
        Assert.Contains(Path.GetFullPath(router.ConfigPath), approvePaths);            // ApprovedSlots
        Assert.Contains(Path.GetFullPath(desktop.PathOf("approve.json")), approvePaths); // the approve file

        desktop.Ok("", "slot", "accept", desktop.PathOf("approve.json"));
        fake.Switches.Clear();
        router.Ok("", "slot", "merge", desktop.PathOf("approve.json.receipt.json"));

        var mergePaths = fake.Switches.Select(s => s.Path).ToList();
        Assert.Contains(Path.GetFullPath(router.ConfigPath), mergePaths);
        Assert.Contains(Path.GetFullPath(Assert.Single(router.Backups)), mergePaths);
        Assert.All(fake.Switches, s => Assert.Equal((UserUid, UserGid), (s.Uid, s.Gid)));
    }

    // Brief T74 P3m: under sudo the legacy-key sweep rewrites the live config and an old backup as the folder's owner,
    // 0600 whatever mode they had (slots --ack, and slot approve on a machine whose config carries the key and a keyring).
    [UnixFact("no identity switch on Windows")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void Sudo_TheLegacyKeySweep_RewritesAsTheFoldersOwner_Mode0600()
    {
        const string Member = "PendingSlotPrivateKey";
        var keys = SimulatedYubiKeyService.WithKeys(11111111, 22222222);
        keys.PluggedIn = [];
        var clock = new SettableClock(new DateTimeOffset(2026, 12, 4, 10, 0, 0, TimeSpan.Zero));
        using var router = new FleetMachine("router", keys) { Tpm = RandomNumberGenerator.GetBytes(32), Time = clock };
        router.Ok("", "init", "--tpm");
        keys.PluggedIn = [11111111];
        using var desktop = new FleetMachine("desktop", keys) { Time = clock };
        desktop.Ok("", "slot", "request", desktop.PathOf("request.json"));
        var key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        foreach (var (machine, command) in new (FleetMachine, string[])[]
                 {
                     (router, ["slots", "--ack"]),
                     (router, ["slot", "approve", desktop.PathOf("request.json"), desktop.PathOf("approve.json")]),
                 })
        {
            var node = System.Text.Json.Nodes.JsonNode.Parse(machine.ConfigText)!.AsObject();
            node[Member] = key;
            File.WriteAllText(machine.ConfigPath, node.ToJsonString());
            var backup = machine.PathOf("config.json.bak-20261101T000000000Z");
            File.WriteAllText(backup, $"{{\"{Member}\":\"{key}\",\"FutureField\":1}}");
            foreach (var file in new[] { machine.ConfigPath, backup })
                File.SetUnixFileMode(file, OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            var fake = AsRoot();
            machine.Ownership = new DirectoryOwnerMatcher(fake);

            machine.Ok("", command);
            machine.Ownership = null;

            var paths = fake.Switches.Select(s => s.Path).ToList();
            foreach (var file in new[] { machine.ConfigPath, backup })
            {
                Assert.False(File.ReadAllText(file).Contains(Member, StringComparison.Ordinal), $"{Path.GetFileName(file)} still has {Member}");
                Assert.Contains(Path.GetFullPath(file), paths);
                Assert.Equal(OwnerOnly, File.GetUnixFileMode(file));
            }
            Assert.All(fake.Switches, s => Assert.Equal((UserUid, UserGid), (s.Uid, s.Gid)));
            File.Delete(backup);
        }
    }

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void Privileged_WriteToASymlink_ReplacesTheLink_AndNeverTouchesItsTarget()
    {
        // MiMo review: 'sudo tswap export ~/x.json' with ~/x.json a link to /etc/shadow must not
        // write through the link.
        File.WriteAllText(_rootsFile, "root's file");
        var link = P("export.json");
        File.CreateSymbolicLink(link, _rootsFile);
        var fake = AsRoot();
        var storage = new Storage(_dir, new DirectoryOwnerMatcher(fake));

        storage.WriteFile(link, "{\"export\":1}");

        Assert.Equal("root's file", File.ReadAllText(_rootsFile));
        Assert.Null(new FileInfo(link).LinkTarget);
        Assert.Equal("{\"export\":1}", File.ReadAllText(link));
        Assert.Equal([(link, UserUid, UserGid)], fake.Switches);
        Assert.Equal(OwnerOnly, File.GetUnixFileMode(link));
    }

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void Privileged_BackupOfAConfigJsonLinkedToARootFile_IsReadAsTheUser_AndFails()
    {
        // GLM review: the backup read config.json through a planted symlink as root and handed the
        // copy to the folder's owner.
        var fake = AsRoot();
        PlantRootsFile(fake);
        File.CreateSymbolicLink(P("config.json"), _rootsFile);
        var storage = new Storage(_dir, new DirectoryOwnerMatcher(fake));

        var ex = Assert.Throws<TswapException>(() => storage.BackupConfig());

        Assert.Empty(Directory.GetFiles(_dir, "config.json.bak-*"));
        Assert.DoesNotContain("chown", ex.Message); // never advise chowning through a link
    }

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void Privileged_LoadingAConfigJsonLinkedToARootFile_IsReadAsTheUser_AndFails()
    {
        var fake = AsRoot();
        PlantRootsFile(fake);
        File.CreateSymbolicLink(P("config.json"), _rootsFile);
        var storage = new Storage(_dir, new DirectoryOwnerMatcher(fake));

        var ex = Assert.Throws<TswapException>(() => storage.LoadConfig());

        Assert.Contains(P("config.json"), ex.Message);
        Assert.DoesNotContain("chown", ex.Message);
    }

    [UnixFact]
    public void Privileged_AConfigJsonLeftRootOwnedByAnEarlierSudoRun_SaysHowToFixIt()
    {
        // GLM re-review: a vault file an earlier release wrote as root (0600) is unreadable as the
        // folder's owner; the user must get the fix, not a bare "access denied".
        var fake = AsRoot();
        new Storage(_dir, new DirectoryOwnerMatcher(new FakeOwnership(privileged: false, euid: UserUid))).SaveConfig(SampleConfig());
        fake.RootOnly.Add(P("config.json"));
        var storage = new Storage(_dir, new DirectoryOwnerMatcher(fake));

        var ex = Assert.Throws<TswapException>(() => storage.LoadConfig());

        Assert.Contains($"sudo chown -h {UserUid}:{UserGid} '{P("config.json")}'", ex.Message);
    }

    [Fact]
    public void AConfigJsonWithAByteOrderMark_StillLoads()
    {
        // GLM re-review: File.ReadAllText stripped a BOM; the byte read must too.
        var storage = new Storage(_dir, new DirectoryOwnerMatcher(new FakeOwnership(privileged: false, euid: UserUid)));
        storage.SaveConfig(SampleConfig() with { YubiKeySerials = [42] });
        File.WriteAllBytes(P("config.json"), [0xEF, 0xBB, 0xBF, .. File.ReadAllBytes(P("config.json"))]);

        Assert.Equal([42], storage.LoadConfig().YubiKeySerials);
    }

    [Fact]
    public void AWriteThatFailsAfterTheTempFileExists_LeavesNoTempFile()
    {
        // The target is a non-empty folder, so the final rename fails after the temp is written.
        var storage = new Storage(_dir, new DirectoryOwnerMatcher(new FakeOwnership(privileged: false, euid: UserUid)));
        Directory.CreateDirectory(Path.Combine(P("config.json"), "occupied"));

        var ex = Record.Exception(() => storage.SaveConfig(SampleConfig()));

        Assert.True(ex is IOException or UnauthorizedAccessException, $"{ex}"); // Windows: UnauthorizedAccess

        Assert.Empty(Directory.GetFiles(_dir));
    }

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void Privileged_TheFoldersOwnerCannotBeRead_RefusesBeforeWriting()
    {
        // MiMo review: a failed statx used to fall back silently to a root-owned file.
        var fake = AsRoot();
        fake.OwnerUnreadable = true;
        // Brief T7 item 6: a 0700 folder (as tswap creates it since T5), so the write itself refuses,
        // not the narrowing of a wider folder first (covered below).
        File.SetUnixFileMode(_dir, OwnerOnly | UnixFileMode.UserExecute);
        var storage = new Storage(_dir, new DirectoryOwnerMatcher(fake));

        var ex = Assert.Throws<TswapException>(() => storage.SaveConfig(SampleConfig()));

        Assert.Contains(_dir, ex.Message);
        Assert.Empty(Directory.GetFiles(_dir));
    }

    [UnixFact]
    public void Privileged_TheSwitchFails_TheOldFileIsKept_AndNothingIsWritten()
    {
        var storage = new Storage(_dir, new DirectoryOwnerMatcher(new FakeOwnership(privileged: false, euid: UserUid)));
        storage.SaveConfig(SampleConfig());
        var before = File.ReadAllText(P("config.json"));
        var fake = AsRoot();
        fake.LegacyBaseTypeSwitchFailure = true;
        var failing = new Storage(_dir, new DirectoryOwnerMatcher(fake));

        var ex = Assert.Throws<TswapException>(() => failing.SaveConfig(SampleConfig() with { YubiKeySerials = [1] }));

        Assert.Contains("nothing was done", ex.Message);
        Assert.Equal(before, File.ReadAllText(P("config.json")));
        Assert.Equal([P("config.json")], Directory.GetFiles(_dir).Select(Path.GetFullPath));
    }

    [DllImport("libc", EntryPoint = "umask")]
    private static extern uint SetUmask(uint mask);

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void NewFilesAndFolders_AreOwnerOnly_EvenUnderUmask0()
    {
        var old = SetUmask(0);
        try
        {
            var vault = Path.Combine(_dir, "new", "tswap");
            var storage = new Storage(vault, new DirectoryOwnerMatcher(new FakeOwnership(privileged: false, euid: UserUid)));

            storage.SaveConfig(SampleConfig());
            storage.SaveSecrets(new SecretsDb([]), RandomNumberGenerator.GetBytes(32));
            var backup = storage.BackupConfig();
            storage.WriteFile(Path.Combine(vault, "receipt.json"), "{}");

            Assert.Equal(OwnerOnly | UnixFileMode.UserExecute, File.GetUnixFileMode(vault));
            foreach (var file in new[] { "config.json", "secrets.json.enc", Path.GetFileName(backup), "receipt.json" })
                Assert.Equal(OwnerOnly, File.GetUnixFileMode(Path.Combine(vault, file)));
        }
        finally
        {
            SetUmask(old);
        }
    }

    [UnixFact]
    public void TheRealUnixCalls_ReadTheOwnerOfAFolderAndOfALinkItself()
    {
        var real = new UnixOwnership();
        var owner = real.GetOwner(_dir);

        Assert.NotNull(owner);
        Assert.Equal(real.EffectiveUid, owner!.Value.Uid); // this process created the folder
        var link = P("link");
        File.CreateSymbolicLink(link, "/"); // the target is root's; the link itself is ours
        Assert.Equal(owner, real.GetOwner(link));
    }

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void Tighten_ReturnsWhatHappened()
    {
        // Brief T36 (#347): the result says what happened, so a caller can tell a narrowed file from one left alone.
        var matcher = new DirectoryOwnerMatcher();
        var wide = P("wide");
        var tight = P("tight");
        var link = P("link");
        File.WriteAllText(wide, "x");
        File.WriteAllText(tight, "x");
        File.SetUnixFileMode(wide, OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        File.SetUnixFileMode(tight, OwnerOnly);
        var target = P("target");
        File.WriteAllText(target, "x");
        File.SetUnixFileMode(target, OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        File.CreateSymbolicLink(link, target);

        Assert.Equal(TightenResult.Tightened, matcher.Tighten(wide));
        Assert.Equal(OwnerOnly, File.GetUnixFileMode(wide));
        Assert.Equal(TightenResult.Unchanged, matcher.Tighten(tight));
        Assert.Equal(TightenResult.Unchanged, matcher.Tighten(link));
        Assert.Equal(OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead, File.GetUnixFileMode(target));
        Assert.Equal(TightenResult.Unchanged, matcher.Tighten(P("missing")));
    }
}

/// <summary>Brief B3a (#171), D10: a <see cref="ReplaceCalls"/> whose every call can be replaced; counts fchown calls.</summary>
public sealed class FakeReplaceCalls : ReplaceCalls
{
    public bool? WindowsPath { get; init; }
    public Func<string, (uint Gid, UnixFileMode Mode)?>? OnStat { get; init; }
    public Func<FileStream, int, (uint Gid, UnixFileMode Mode)?>? OnFstat { get; init; }
    public Func<int>? OnFchown { get; init; }
    public Func<int>? OnRename { get; init; }
    public Action? OnFsync { get; init; }
    public Action<string, string, string>? OnReplace { get; init; }
    public Func<string, bool>? AttributesThrow { get; init; }
    public Func<string, bool?>? OnDelete { get; init; }
    public Action<string>? AfterCreate { get; init; }
    public int Fchowns { get; private set; }
    private int _fstats;
    private int _names;

    /// <summary>PR #530 r1: deterministic copy names (000000000001, 000000000002, ...), so a test can name each path.</summary>
    public override string RandomHex() => (++_names).ToString("D12", System.Globalization.CultureInfo.InvariantCulture);

    public override bool? Windows => WindowsPath;

    public override (uint Gid, UnixFileMode Mode)? Stat(string path) => OnStat is { } f ? f(path) : base.Stat(path);

    public override (uint Gid, UnixFileMode Mode)? Fstat(FileStream stream) => OnFstat is { } f ? f(stream, ++_fstats) : base.Fstat(stream);

    public override int Fchown(FileStream stream, uint gid)
    {
        Fchowns++;
        return OnFchown is { } f ? f() : base.Fchown(stream, gid);
    }

    public override int Rename(string source, string target) => OnRename is { } f ? f() : base.Rename(source, target);

    public override void FsyncFolder(string folder)
    {
        if (OnFsync is { } f)
            f();
        else
            base.FsyncFolder(folder);
    }

    public override void Replace(string source, string target, string backup)
    {
        if (OnReplace is { } f)
            f(source, target, backup);
        else
            base.Replace(source, target, backup);
    }

    public override FileStream CreateTemporary(string path, bool windows)
    {
        var stream = base.CreateTemporary(path, windows);
        AfterCreate?.Invoke(path);
        return stream;
    }

    protected override void Attributes(string path)
    {
        if (AttributesThrow?.Invoke(path) == true)
            throw new UnauthorizedAccessException("probe");
        base.Attributes(path);
    }

    public override bool TryDelete(string path) => OnDelete?.Invoke(path) ?? base.TryDelete(path);

    /// <summary>Installs <paramref name="calls"/> for the scope.</summary>
    public static IDisposable Arm(ReplaceCalls calls)
    {
        DirectoryOwnerMatcher.ReplaceCallsForTests = calls;
        return new Undo();
    }

    private sealed class Undo : IDisposable
    {
        public void Dispose() => DirectoryOwnerMatcher.ReplaceCallsForTests = null;
    }
}

/// <summary>
/// #524: <see cref="DirectoryOwnerMatcher.WriteAtomic"/> over an existing file on Windows, for each outcome of Win32's
/// <c>ReplaceFileW</c>, on every OS through the matcher's own <see cref="FakeReplaceCalls"/>. No failure may lose the file.
/// </summary>
public sealed class WriteAtomicWindowsTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("tswap-atomic-win-").FullName;
    private readonly string _target;
    private static readonly byte[] Before = "before"u8.ToArray();
    private static readonly byte[] After = "after"u8.ToArray();

    public WriteAtomicWindowsTests()
    {
        _target = Path.Combine(_dir, "config.json");
        File.WriteAllBytes(_target, Before);
    }

    public void Dispose() => Directory.Delete(_dir, true);

    private string Temporary => _target + ".000000000001.tmp";
    private string Backup => _target + ".000000000002.bak";
    private string[] Names() => [.. Directory.GetFiles(_dir).Select(Path.GetFileName).Order(StringComparer.Ordinal)!];
    private static IOException Win32(int code) => new($"Win32 {code}", unchecked((int)0x80070000) | code);
    private readonly List<string> _warned = [];
    private void Write(FakeReplaceCalls calls) =>
        new DirectoryOwnerMatcher { WriteAtomicCalls = calls, KeptBackupWarning = _warned.Add }.WriteAtomic(_target, After);

    [Fact]
    public void Success_ReplacesAndLeavesNoOtherFile()
    {
        Write(new FakeReplaceCalls { WindowsPath = true });
        Assert.Equal(After, File.ReadAllBytes(_target));
        Assert.Equal(["config.json"], Names());
        Assert.Empty(_warned);
    }

    [Fact]
    public void ANewFile_IsMovedIntoPlace_NotReplaced()
    {
        File.Delete(_target);
        Write(new FakeReplaceCalls { WindowsPath = true, OnReplace = (_, _, _) => throw Win32(2) });
        Assert.Equal(After, File.ReadAllBytes(_target));
        Assert.Equal(["config.json"], Names());
    }

    [Theory]
    [InlineData(1175)]
    [InlineData(1176)]
    [InlineData(32)]
    public void AFailureThatLeavesTheFileInPlace_ThrowsAsIs_AndRemovesTheTemporary(int code)
    {
        var thrown = Win32(code);
        var ex = Assert.Throws<IOException>(() => Write(new FakeReplaceCalls { WindowsPath = true, OnReplace = (_, _, _) => throw thrown }));
        Assert.Same(thrown, ex);
        Assert.Equal(Before, File.ReadAllBytes(_target));
        Assert.Equal(["config.json"], Names());
    }

    [Fact]
    public void AnAccessFailure_KeepsItsType()
    {
        Assert.Throws<UnauthorizedAccessException>(() =>
            Write(new FakeReplaceCalls { WindowsPath = true, OnReplace = (_, _, _) => throw new UnauthorizedAccessException("denied") }));
        Assert.Equal(Before, File.ReadAllBytes(_target));
        Assert.Equal(["config.json"], Names());
    }

    [Fact]
    public void Error1177_DeletesNothing_AndSaysWhereEachCopyIs()
    {
        var ex = Assert.Throws<IOException>(() => Write(new FakeReplaceCalls
        {
            WindowsPath = true,
            OnReplace = (_, target, backup) =>
            {
                File.Move(target, backup);
                throw Win32(1177);
            },
        }));

        Assert.Equal(Before, File.ReadAllBytes(Backup));
        Assert.Equal(After, File.ReadAllBytes(Temporary));
        Assert.Equal(["config.json.000000000001.tmp", "config.json.000000000002.bak"], Names());
        Assert.Contains($"what it held before is in {Backup}, and the new version is in {Temporary}.", ex.Message);
        Assert.Contains("Win32 1177", ex.Message);
    }

    /// <summary>What a replace without a backup name did on 1176: the file is gone, the new version is the one copy.</summary>
    [Fact]
    public void TheFileGone_NoBackup_TheNewVersionIsKept()
    {
        var ex = Assert.Throws<IOException>(() => Write(new FakeReplaceCalls
        {
            WindowsPath = true,
            OnReplace = (_, target, _) =>
            {
                File.Delete(target);
                throw Win32(1176);
            },
        }));
        Assert.Equal(After, File.ReadAllBytes(Temporary));
        Assert.Contains($"the file is gone, and there is no copy of what it held before. Nothing was deleted by tswap: the new version is in {Temporary}.", ex.Message);
    }

    [Fact]
    public void ACopyThatCantBeExamined_DeletesNothing()
    {
        var ex = Assert.Throws<IOException>(() => Write(new FakeReplaceCalls
        {
            WindowsPath = true,
            OnReplace = (_, _, _) => throw Win32(5),
            AttributesThrow = p => p == _target,
        }));
        Assert.Equal(Before, File.ReadAllBytes(_target));
        Assert.Equal(After, File.ReadAllBytes(Temporary));
        Assert.Contains(Backup, ex.Message);
    }

    [Fact]
    public void ABackupThatCantBeDeleted_IsASuccess_AndIsNamed()
    {
        Write(new FakeReplaceCalls { WindowsPath = true, OnDelete = _ => false });
        Assert.Equal(After, File.ReadAllBytes(_target));
        Assert.Equal(Before, File.ReadAllBytes(Backup));
        Assert.Equal([$"Warning: {_target} was written, but tswap couldn't delete {Backup}, which holds what it held before. Delete it by hand."], _warned);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AReplaceThatFinishedDespiteItsError_IsASuccess_AndItsBackupGoesOrIsNamed(bool deletable)
    {
        Write(new FakeReplaceCalls
        {
            WindowsPath = true,
            OnReplace = (source, target, backup) =>
            {
                File.Move(target, backup);
                File.Move(source, target);
                throw Win32(5);
            },
            OnDelete = _ => deletable ? null : false,
        });
        Assert.Equal(After, File.ReadAllBytes(_target));
        Assert.Equal(!deletable, File.Exists(Backup));
        Assert.Equal(deletable ? 0 : 1, _warned.Count);
    }

    [Fact]
    public void ATemporaryThatCantBeDeleted_IsNamed()
    {
        var ex = Assert.Throws<IOException>(() =>
            Write(new FakeReplaceCalls { WindowsPath = true, OnReplace = (_, _, _) => throw Win32(32), OnDelete = _ => false }));
        Assert.Equal(Before, File.ReadAllBytes(_target));
        Assert.Contains($"{_target} is unchanged; the version that wasn't saved is left in {Temporary}.", ex.Message);
    }

    /// <summary>The orphan sweep of a later durable write removes old <c>.tmp</c> files; the kept original isn't one.</summary>
    [Fact]
    public void TheKeptOriginal_SurvivesTheOrphanSweep()
    {
        Assert.Throws<IOException>(() => Write(new FakeReplaceCalls
        {
            WindowsPath = true,
            OnReplace = (_, target, backup) =>
            {
                File.Move(target, backup);
                throw Win32(1177);
            },
        }));
        foreach (var file in Directory.GetFiles(_dir))
            File.SetLastWriteTimeUtc(file, DateTime.UtcNow.AddHours(-3));

        new DirectoryOwnerMatcher().WriteDurable(Path.Combine(_dir, "other"), [1]);

        Assert.False(File.Exists(Temporary), "the sweep didn't run");
        Assert.Equal(Before, File.ReadAllBytes(Backup));
    }

    [WindowsFact]
    public void TheRealReplace_KeepsAttributes_AndLeavesNoOtherFile()
    {
        File.SetAttributes(_target, File.GetAttributes(_target) | FileAttributes.Hidden);
        new DirectoryOwnerMatcher().WriteAtomic(_target, After);
        Assert.Equal(After, File.ReadAllBytes(_target));
        Assert.True(File.GetAttributes(_target).HasFlag(FileAttributes.Hidden));
        Assert.Single(Directory.GetFileSystemEntries(_dir));
    }

    [WindowsFact]
    public void TheRealReplace_OfAFileHeldOpen_LeavesItInPlace()
    {
        using (new FileStream(_target, FileMode.Open, FileAccess.Read, FileShare.None))
            Assert.Throws<IOException>(() => new DirectoryOwnerMatcher().WriteAtomic(_target, After));
        Assert.Equal(Before, File.ReadAllBytes(_target));
        Assert.Equal(["config.json"], Names());
    }
}

/// <summary>
/// Brief B3a (#171), D10: <see cref="DirectoryOwnerMatcher.ReplaceUserFile"/>'s outcome table, through
/// <see cref="FakeReplaceCalls"/>. The Windows rows drive the Windows path on every OS (its system calls are the seam's);
/// the rows that need the real Windows file system are [WindowsFact].
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ReplaceUserFileTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("tswap-replace-").FullName;
    private readonly string _target;
    private static readonly byte[] Original = "original: Zq9-plaintext\n"u8.ToArray();
    private static readonly byte[] Rewritten = "original: \"\"  # tswap: x\n"u8.ToArray();

    public ReplaceUserFileTests()
    {
        _target = Path.Combine(_dir, "values.yaml");
        File.WriteAllBytes(_target, Original);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(_target, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
    }

    public void Dispose()
    {
        DirectoryOwnerMatcher.ReplaceCallsForTests = null;
        Directory.Delete(_dir, true);
    }

    private string[] Names() => [.. Directory.GetFiles(_dir).Select(Path.GetFileName).Order(StringComparer.Ordinal)!];

    private ReplaceOutcome Replace(FakeReplaceCalls calls)
    {
        using var _ = FakeReplaceCalls.Arm(calls);
        return DirectoryOwnerMatcher.ReplaceUserFile(_target, Rewritten);
    }

    private static IOException Win32(int code) => new($"Win32 {code}", unchecked((int)0x80070000) | code);

    [Fact]
    public void Unix_Replaced_KeepsModeAndRewrites()
    {
        if (OperatingSystem.IsWindows())
            return;
        var outcome = Replace(new FakeReplaceCalls { WindowsPath = false });
        Assert.Equal(ReplaceStatus.Replaced, outcome.Status);
        Assert.Equal(Rewritten, File.ReadAllBytes(_target));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, File.GetUnixFileMode(_target));
        Assert.Equal(["values.yaml"], Names());
    }

    [Fact]
    public void GroupNotMember_EpermIsUnchanged_TemporaryGone()
    {
        if (OperatingSystem.IsWindows())
            return;
        var calls = new FakeReplaceCalls
        {
            WindowsPath = false,
            OnFstat = (_, n) => (4242u, UnixFileMode.UserRead | UnixFileMode.UserWrite),
            OnFchown = () => 1,
        };
        var outcome = Replace(calls);
        Assert.Equal((ReplaceStatus.Unchanged, UnchangedCause.Group), (outcome.Status, outcome.Cause));
        Assert.Equal(1, calls.Fchowns);
        Assert.Equal(Original, File.ReadAllBytes(_target));
        Assert.Equal(["values.yaml"], Names());
    }

    [Fact]
    public void GroupAlreadyRight_NoFchown()
    {
        if (OperatingSystem.IsWindows())
            return;
        var calls = new FakeReplaceCalls { WindowsPath = false };
        var outcome = Replace(calls);
        Assert.Equal(ReplaceStatus.Replaced, outcome.Status);
        Assert.Equal(0, calls.Fchowns);
    }

    [Fact]
    public void ModeDidntStick_IsUnchanged()
    {
        if (OperatingSystem.IsWindows())
            return;
        var outcome = Replace(new FakeReplaceCalls
        {
            WindowsPath = false,
            // The second fstat (after the chmod) reports the mode without its set-gid bit.
            OnStat = _ => (0u, UnixFileMode.SetGroup | UnixFileMode.UserRead | UnixFileMode.UserWrite),
            OnFstat = (s, n) => n == 1 ? (0u, UnixFileMode.UserRead) : (0u, UnixFileMode.UserRead | UnixFileMode.UserWrite),
        });
        Assert.Equal((ReplaceStatus.Unchanged, UnchangedCause.Mode), (outcome.Status, outcome.Cause));
        Assert.Equal(Original, File.ReadAllBytes(_target));
        Assert.Equal(["values.yaml"], Names());
    }

    [Fact]
    public void RenameFails_TargetPresent_TemporaryDeleted()
    {
        if (OperatingSystem.IsWindows())
            return;
        var outcome = Replace(new FakeReplaceCalls { WindowsPath = false, OnRename = () => 5 });
        Assert.Equal(ReplaceStatus.Unchanged, outcome.Status);
        Assert.Equal(Original, File.ReadAllBytes(_target));
        Assert.Equal(["values.yaml"], Names());
    }

    [Fact]
    public void RenameFails_TargetGone_NothingDeleted()
    {
        if (OperatingSystem.IsWindows())
            return;
        // The rename fails and the target is then gone (lstat finds nothing there).
        var outcome = Replace(new FakeReplaceCalls
        {
            WindowsPath = false,
            OnRename = () =>
            {
                File.Move(_target, _target + ".elsewhere");
                return 5;
            },
        });
        Assert.Equal(ReplaceStatus.Unknown, outcome.Status);
        Assert.True(File.Exists(outcome.Temporary), "the temporary file was deleted");
        Assert.Null(outcome.Backup);
    }

    [Fact]
    public void RenameThenFsyncFails_IsReplaced()
    {
        if (OperatingSystem.IsWindows())
            return;
        var outcome = Replace(new FakeReplaceCalls { WindowsPath = false, OnFsync = () => throw new IOException("fsync") });
        Assert.Equal(ReplaceStatus.Replaced, outcome.Status);
        Assert.Equal(Rewritten, File.ReadAllBytes(_target));
    }

    [Fact]
    public void TemporaryNotDeleted_IsReported()
    {
        if (OperatingSystem.IsWindows())
            return;
        var outcome = Replace(new FakeReplaceCalls
        {
            WindowsPath = false,
            OnRename = () => 5,
            OnDelete = p => p.EndsWith(".tmp", StringComparison.Ordinal) ? false : null,
        });
        Assert.Equal(ReplaceStatus.Unchanged, outcome.Status);
        Assert.True(outcome.TemporaryLeft);
        Assert.True(File.Exists(outcome.Temporary));
    }

    // ── the Windows path (File.Replace with a backup name; ReplaceFileW's table), on every OS through the seam ──

    [Fact]
    public void Replace_1175_BothKeepTheirNames_Unchanged()
    {
        var outcome = Replace(new FakeReplaceCalls { WindowsPath = true, OnReplace = (_, _, _) => throw Win32(1175) });
        Assert.Equal(ReplaceStatus.Unchanged, outcome.Status);
        Assert.Equal(Original, File.ReadAllBytes(_target));
        Assert.Equal(["values.yaml"], Names());
    }

    [Fact]
    public void Replace_1176_WithABackupName_Unchanged()
    {
        var outcome = Replace(new FakeReplaceCalls { WindowsPath = true, OnReplace = (_, _, _) => throw Win32(1176) });
        Assert.Equal(ReplaceStatus.Unchanged, outcome.Status);
        Assert.Equal(Original, File.ReadAllBytes(_target));
        Assert.Equal(["values.yaml"], Names());
    }

    [Fact]
    public void Replace_1177_OriginalAtBackup_NothingDeleted()
    {
        var outcome = Replace(new FakeReplaceCalls
        {
            WindowsPath = true,
            OnReplace = (_, target, backup) =>
            {
                File.Move(target, backup);
                throw Win32(1177);
            },
        });
        Assert.Equal(ReplaceStatus.OriginalAtBackup, outcome.Status);
        Assert.Equal(Original, File.ReadAllBytes(outcome.Backup!));
        Assert.Equal(Rewritten, File.ReadAllBytes(outcome.Temporary));
        Assert.False(File.Exists(_target));
    }

    [Fact]
    public void Replace_OtherError_Unchanged()
    {
        var outcome = Replace(new FakeReplaceCalls { WindowsPath = true, OnReplace = (_, _, _) => throw Win32(87) });
        Assert.Equal(ReplaceStatus.Unchanged, outcome.Status);
        Assert.Equal(Original, File.ReadAllBytes(_target));
        Assert.Equal(["values.yaml"], Names());
    }

    [Fact]
    public void Replace_ProbeThrows_Unknown_NothingDeleted()
    {
        var outcome = Replace(new FakeReplaceCalls
        {
            WindowsPath = true,
            OnReplace = (_, _, _) => throw Win32(87),
            AttributesThrow = p => p.EndsWith("values.yaml", StringComparison.Ordinal),
        });
        Assert.Equal(ReplaceStatus.Unknown, outcome.Status);
        Assert.True(File.Exists(outcome.Temporary), "the temporary file was deleted");
        Assert.Equal(Original, File.ReadAllBytes(_target));
    }

    [Fact]
    public void Replace_BackupLeft_IsReplaced_WithTheBackup()
    {
        var outcome = Replace(new FakeReplaceCalls { WindowsPath = true, OnDelete = p => p.EndsWith(".tmp", StringComparison.Ordinal) ? false : null });
        Assert.Equal(ReplaceStatus.Replaced, outcome.Status);
        Assert.True(outcome.BackupLeft);
        Assert.Equal(Original, File.ReadAllBytes(outcome.Backup!));
        Assert.Equal(Rewritten, File.ReadAllBytes(_target));
    }

    [Fact]
    public void Replace_RealBackupDeleted()
    {
        var outcome = Replace(new FakeReplaceCalls { WindowsPath = true });
        Assert.Equal((ReplaceStatus.Replaced, false), (outcome.Status, outcome.BackupLeft));
        Assert.Equal(["values.yaml"], Names());
        Assert.Equal(Rewritten, File.ReadAllBytes(_target));
    }

    [Fact]
    public void Replace_FinishedDespiteError_BackupKept()
    {
        var outcome = Replace(new FakeReplaceCalls
        {
            WindowsPath = true,
            OnReplace = (source, target, backup) =>
            {
                File.Replace(source, target, backup);
                throw Win32(87);
            },
        });
        Assert.Equal((ReplaceStatus.Replaced, true), (outcome.Status, outcome.BackupLeft));
        Assert.Equal(Original, File.ReadAllBytes(outcome.Backup!));
    }

    [WindowsFact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void WindowsTempAcl_IsCurrentUserOnly()
    {
        if (!OperatingSystem.IsWindows())
            return;
        var seen = new List<bool>();
        Replace(new FakeReplaceCalls
        {
            AfterCreate = path =>
            {
                var security = new FileInfo(path).GetAccessControl();
                var user = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
                var rules = security.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier));
                seen.Add(security.AreAccessRulesProtected && rules.Count > 0
                    && rules.Cast<System.Security.AccessControl.FileSystemAccessRule>().All(r =>
                        r.AccessControlType == System.Security.AccessControl.AccessControlType.Allow && user.Equals(r.IdentityReference)));
            },
        });
        Assert.Equal([true], seen);
    }

    [WindowsFact]
    public void WindowsAttributes_HiddenKept()
    {
        if (!OperatingSystem.IsWindows())
            return;
        File.SetAttributes(_target, File.GetAttributes(_target) | FileAttributes.Hidden);
        var outcome = Replace(new FakeReplaceCalls());
        Assert.Equal(ReplaceStatus.Replaced, outcome.Status);
        Assert.True(File.GetAttributes(_target).HasFlag(FileAttributes.Hidden));
    }
}
