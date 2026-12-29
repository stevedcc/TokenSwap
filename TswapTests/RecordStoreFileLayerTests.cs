using System.Runtime.InteropServices;
using System.Security.Cryptography;
using TswapCore;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// Brief T6 item 8 (decision 10, T5, #194): every file of the record store's vault folder and the
/// config dir goes through <see cref="DirectoryOwnerMatcher"/>: under sudo as the folder's owner
/// (T5's fake identity switch and "root-only" file stand in for root), files created 0600 and
/// folders 0700 whatever the umask, and an existing vault with wider modes has its vault folder narrowed
/// when a command opens it (brief T36, #347) and its config folder on the next write, each with one
/// notice. Unix only (every test returns on Windows).
/// </summary>
[System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
public sealed class RecordStoreFileLayerTests : IDisposable
{
    private const uint UserUid = 1000;
    private const uint UserGid = 1001;
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode FolderOwnerOnly = OwnerOnly | UnixFileMode.UserExecute;

    private readonly SimulatedYubiKeyService _keys = SimulatedYubiKeyService.WithKeys(SerialA, SerialB);
    private readonly FleetMachine _m;
    private readonly string _outside = Path.Combine(Path.GetTempPath(), "tswap-outside-" + Guid.NewGuid().ToString("N")[..8]);

    public RecordStoreFileLayerTests()
    {
        _m = new FleetMachine("filelayer", _keys);
        Directory.CreateDirectory(_outside);
    }

    public void Dispose()
    {
        _m.Dispose();
        if (!Directory.Exists(_outside))
            return;
        if (!OperatingSystem.IsWindows())
            foreach (var file in Directory.GetFiles(_outside))
                File.SetUnixFileMode(file, OwnerOnly);
        Directory.Delete(_outside, true);
    }

    private static FileOwnershipTests.FakeOwnership AsRoot() => new(privileged: true, euid: 0);

    private static string Full(string path) => Path.GetFullPath(path);

    [UnixFact("no identity switch on Windows")]
    public void UnderSudo_EveryRecordKeyringBackupAndTempFolderWrite_IsDoneAsTheFoldersOwner()
    {
        _keys.PluggedIn = [SerialA, SerialB];
        // Brief T16-S1: the XOR vault written as 0.1's init did (init makes record vaults now).
        ClassicVaultTestSupport.CreateXorVault(_m, secrets: new Dictionary<string, Secret> { ["s"] = new("v", DateTime.UtcNow, DateTime.UtcNow) });
        var fake = AsRoot();
        _m.Ownership = new DirectoryOwnerMatcher(fake);

        // The conversion: temp folder (keyring + records), rename, config backup, secrets backup.
        _m.Ok("1\n", "migrate", "--to-records");
        var paths = fake.Switches.Select(s => s.Path).ToList();
        var tempDirs = paths.Where(p => p.Contains("vault.tmp-")).ToList();
        Assert.Contains(tempDirs, p => p.EndsWith("/keyring", StringComparison.Ordinal));
        Assert.Contains(tempDirs, p => p.Contains("/records/"));
        Assert.Contains(Full(_m.VaultDir!), paths); // the rename into place
        Assert.Contains(Full(Assert.Single(_m.Backups)), paths);
        Assert.Contains(paths, p => p.StartsWith(Full(_m.SecretsPath) + ".bak-", StringComparison.Ordinal));

        // A record write, a keyring write (slot add) and its config backup.
        fake.Switches.Clear();
        _keys.PluggedIn = [SerialA];
        _m.Ok("w", "ingest", "t");
        Assert.Contains(paths = fake.Switches.Select(s => s.Path).ToList(), p => p.StartsWith(Full(_m.RecordsDir) + "/", StringComparison.Ordinal) && p.Length > _m.RecordsDir.Length + 60);
        Assert.Contains(Full(_m.ConfigPath), paths); // LastHlc
        Assert.All(fake.Switches, s => Assert.Equal((UserUid, UserGid), (s.Uid, s.Gid)));

        // Brief T16-S2b: the per-record writes of burn and delete go through the same file layer.
        foreach (var command in new[] { new[] { "burn", "t" }, ["delete", "t"] })
        {
            fake.Switches.Clear();
            _m.Ok("", command);
            Assert.Contains(paths = fake.Switches.Select(s => s.Path).ToList(), p => p.StartsWith(Full(_m.RecordsDir) + "/", StringComparison.Ordinal) && p.Length > _m.RecordsDir.Length + 60);
            Assert.Contains(Full(_m.ConfigPath), paths);
            Assert.All(fake.Switches, s => Assert.Equal((UserUid, UserGid), (s.Uid, s.Gid)));
        }
    }

    [UnixFact]
    public void UnderSudo_AKeyringWrite_AndItsConfigBackup_AreDoneAsTheFoldersOwner()
    {
        _keys.PluggedIn = [SerialA];
        InitRecordVault(_m);
        var fake = AsRoot();
        _m.Ownership = new DirectoryOwnerMatcher(fake);
        _keys.PluggedIn = [SerialA, SerialB];

        _m.Ok("", "slot", "add", "--yubikey");

        var paths = fake.Switches.Select(s => s.Path).ToList();
        Assert.Contains(Full(Path.Combine(_m.VaultDir!, "keyring")), paths);
        Assert.Contains(Full(Assert.Single(_m.Backups)), paths);
        Assert.All(fake.Switches, s => Assert.Equal((UserUid, UserGid), (s.Uid, s.Gid)));
    }

    [UnixFact]
    public void APlantedLinkToARootOnlyFile_IsNotReadThrough()
    {
        _keys.PluggedIn = [SerialA];
        var vaultKey = VaultKey(_m, InitRecordVault(_m));
        _m.Ok("v1", "ingest", "s");
        var record = RecordFile(_m, vaultKey, "s");
        var rootsFile = Path.Combine(_outside, "shadow");
        File.WriteAllText(rootsFile, "root's secret");
        File.SetUnixFileMode(rootsFile, OwnerOnly);
        File.Delete(record);
        File.CreateSymbolicLink(record, rootsFile);
        var fake = AsRoot();
        fake.RootOnly.Add(rootsFile);
        _m.Ownership = new DirectoryOwnerMatcher(fake);

        var get = _m.Run("", "get", "s");
        var names = _m.Run("", "names");
        var rotate = _m.Run("", "rotate", "s");

        Assert.NotEqual(0, get.Exit);
        Assert.Contains(Path.GetFileName(record), get.Err);
        Assert.DoesNotContain("root's secret", get.Out + get.Err + names.Out + names.Err + rotate.Out + rotate.Err);
        Assert.Contains("unreadable", names.Err);
        Assert.NotEqual(0, rotate.Exit);
        Assert.Equal("root's secret", File.ReadAllText(rootsFile));
        Assert.Equal(rootsFile, new FileInfo(record).LinkTarget);
    }

    [UnixFact]
    public void APlantedLinkToARecordOutsideTheFolder_IsReplacedByAWrite_NeverWrittenThrough()
    {
        _keys.PluggedIn = [SerialA];
        var vaultKey = VaultKey(_m, InitRecordVault(_m));
        _m.Ok("v1", "ingest", "s");
        var record = RecordFile(_m, vaultKey, "s");
        var target = Path.Combine(_outside, Path.GetFileName(record));
        File.Move(record, target);
        File.CreateSymbolicLink(record, target);
        var targetBefore = File.ReadAllBytes(target);
        _m.Ownership = new DirectoryOwnerMatcher(AsRoot());

        _m.Ok("", "burn", "s", "seen");

        Assert.Equal(targetBefore, File.ReadAllBytes(target));
        Assert.Null(new FileInfo(record).LinkTarget);
        Assert.Equal(OwnerOnly, File.GetUnixFileMode(record));
        Assert.Contains("seen", _m.Ok("", "burned"));
    }

    [DllImport("libc", EntryPoint = "umask")]
    private static extern uint SetUmask(uint mask);

    [UnixFact]
    public void NewFoldersAre0700_AndFiles0600_UnderUmask0()
    {
        _keys.PluggedIn = [SerialA];
        // Brief T16-S1: a classic keyring vault as 0.1's init --keyring made it, holding "s".
        var (vaultKey, _) = ClassicVaultTestSupport.CreateKeyringVault(_m, "--yubikey");
        new Storage(_m.Dir).SaveSecrets(new SecretsDb(new Dictionary<string, Secret> { ["s"] = new("v", DateTime.UtcNow, DateTime.UtcNow) }), vaultKey);
        var old = SetUmask(0);
        try
        {
            var vaultDir = Path.Combine(_m.Dir, "deep", "new", "vault");
            _m.Ok("", "migrate", "--to-records", "--vault-dir", vaultDir);
            _m.Ok("w", "ingest", "t");
            _m.Ok("", "burn", "t");

            foreach (var folder in new[] { Path.Combine(_m.Dir, "deep"), Path.Combine(_m.Dir, "deep", "new"), vaultDir, Path.Combine(vaultDir, "records") })
                Assert.Equal(FolderOwnerOnly, File.GetUnixFileMode(folder));
            var files = Directory.GetFiles(vaultDir, "*", SearchOption.AllDirectories)
                .Concat([_m.ConfigPath, Assert.Single(_m.Backups)])
                .Concat(Directory.GetFiles(_m.Dir, "secrets.json.enc.bak-*"));
            Assert.All(files, f => Assert.Equal(OwnerOnly, File.GetUnixFileMode(f)));
        }
        finally
        {
            SetUmask(old);
        }
    }

    [UnixFact]
    public void AVaultWithWiderModes_IsNarrowedWhenOpened_ThenTheConfigOnTheNextWrite()
    {
        _keys.PluggedIn = [SerialA];
        InitRecordVault(_m);
        _m.Ok("v1", "ingest", "a");
        _m.Ok("v2", "ingest", "b");
        var folders = new[] { _m.Dir, _m.VaultDir!, _m.RecordsDir };
        var files = Directory.GetFiles(_m.VaultDir!, "*", SearchOption.AllDirectories).Append(_m.ConfigPath).ToArray();
        const UnixFileMode wideFolder = FolderOwnerOnly | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
        const UnixFileMode wideFile = OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
        foreach (var folder in folders)
            File.SetUnixFileMode(folder, wideFolder);
        foreach (var file in files)
            File.SetUnixFileMode(file, wideFile);

        var read = _m.Run("", "names");
        Assert.Equal(0, read.Exit);
        Assert.Equal(FolderOwnerOnly, File.GetUnixFileMode(_m.VaultDir!));
        Assert.Equal(FolderOwnerOnly, File.GetUnixFileMode(_m.RecordsDir));
        Assert.All(Directory.GetFiles(_m.VaultDir!, "*", SearchOption.AllDirectories), f => Assert.Equal(OwnerOnly, File.GetUnixFileMode(f)));
        Assert.Equal(wideFolder, File.GetUnixFileMode(_m.Dir));
        Assert.Equal(wideFile, File.GetUnixFileMode(_m.ConfigPath));
        var readNotice = Assert.Single((read.Out + read.Err).Split('\n'), l => l.Contains("tightened", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(_m.RecordsDir, readNotice);
        Assert.Contains(Path.Combine(_m.VaultDir!, "keyring"), readNotice);
        Assert.DoesNotContain(_m.ConfigPath, readNotice);

        var write = _m.Run("v3", "ingest", "c");

        Assert.Equal(0, write.Exit);
        Assert.Equal(FolderOwnerOnly, File.GetUnixFileMode(_m.Dir));
        Assert.Equal(OwnerOnly, File.GetUnixFileMode(_m.ConfigPath));
        var notices = (write.Out + write.Err).Split('\n').Where(l => l.Contains("tightened", StringComparison.OrdinalIgnoreCase)).ToList();
        var notice = Assert.Single(notices);
        Assert.Contains(_m.ConfigPath, notice);
    }
}
