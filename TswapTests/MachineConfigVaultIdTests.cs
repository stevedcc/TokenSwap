using System.Text;
using System.Text.Json;
using TswapCore;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// Brief T61 (#197), Task 1 (R-8): every config this release writes for a record vault with a keyring carries the
/// keyring's <see cref="Config.VaultId"/>, and writing it never takes the seen-keyring baseline.
/// </summary>
public sealed class MachineConfigVaultIdTests : IDisposable
{
    private readonly SimulatedYubiKeyService _keys = SimulatedYubiKeyService.WithKeys(SerialA, SerialB);
    private readonly List<FleetMachine> _machines = [];

    public void Dispose()
    {
        foreach (var machine in _machines)
            machine.Dispose();
    }

    private FleetMachine Machine(string name, byte[]? tpm = null)
    {
        var machine = new FleetMachine(name, _keys) { Tpm = tpm };
        _machines.Add(machine);
        return machine;
    }

    private static string VaultIdOf(string vaultDir) =>
        Convert.ToBase64String(KeyringCodec.Decode(File.ReadAllBytes(Path.Combine(vaultDir, RecordVaultStore.KeyringFileName))).VaultId);

    private static string[] SeenFiles(FleetMachine machine) => Directory.GetFiles(machine.Dir, "seen-*");

    [Fact]
    public void Init_WritesVaultId_AndNoSeenFile()
    {
        var m = Machine("vid-init");
        InitRecordVault(m);
        Assert.Equal(VaultIdOf(m.VaultDir!), m.Config.VaultId);
        Assert.Empty(SeenFiles(m));
    }

    [Fact]
    public void InitVaultDir_WritesVaultId_AndNoSeenFile()
    {
        var home = Machine("vid-join-home");
        var shared = Path.Combine(home.Dir, "Sync", "tswap");
        home.Ok("", "init", "--yubikey", "--folder", shared);
        var laptop = Machine("vid-join-laptop");
        laptop.Ok("", "init", "--vault-dir", shared);
        Assert.Equal(VaultIdOf(shared), laptop.Config.VaultId);
        Assert.Empty(SeenFiles(laptop));
        // Brief T61 row 52 (code review r1 M-8): the detached store wrote no seen file into the shared folder.
        Assert.Empty(Directory.GetFiles(shared, "seen-*", SearchOption.AllDirectories));
    }

    [Fact]
    public void SlotAccept_WritesVaultId()
    {
        var router = Machine("vid-accept-router", System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var desktop = Machine("vid-accept-desktop");
        _keys.PluggedIn = [];
        router.Ok("", "init", "--tpm");
        var request = desktop.PathOf("request.json");
        var approve = desktop.PathOf("approve.json");
        _keys.PluggedIn = [SerialA];
        desktop.Ok("", "slot", "request", request);
        router.Ok("", "slot", "approve", request, approve);
        desktop.Ok("", "slot", "accept", approve);
        Assert.Equal(VaultIdOf(desktop.VaultDir!), desktop.Config.VaultId);
        Assert.Empty(Directory.GetFiles(desktop.VaultDir!, "seen-*", SearchOption.AllDirectories));
    }

    [Fact]
    public void MigrateToRecords_WritesVaultId()
    {
        var m = Machine("vid-migrate");
        _keys.PluggedIn = [SerialA, SerialB];
        ClassicVaultTestSupport.CreateXorVault(m, secrets: new Dictionary<string, Secret> { ["s"] = new("v", DateTime.UnixEpoch, DateTime.UnixEpoch) });
        m.Ok("1\n", "migrate", "--to-records");
        Assert.Equal(VaultIdOf(m.VaultDir!), m.Config.VaultId);
        // Row 52: the temp folder the migration filled through a detached store, now the vault folder, holds no seen file.
        Assert.Empty(Directory.GetFiles(m.VaultDir!, "seen-*", SearchOption.AllDirectories));
        Assert.Empty(Directory.GetDirectories(m.Dir, "vault.tmp-*"));
    }

    [Fact]
    public void SlotRequest_OnARecordStoreMachine_KeepsVaultId()
    {
        var router = Machine("vid-request-router", System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        _keys.PluggedIn = [SerialA];
        router.Ok("", "init", "--tpm");
        var vaultId = router.Config.VaultId;
        Assert.NotNull(vaultId);
        router.Ok("", "slot", "request", router.PathOf("request.json"));
        Assert.Equal(vaultId, router.Config.VaultId);
    }

    [Fact]
    public void SaveConfig_FolderKeyringUndecodable_WritesTheConfigAsBefore()
    {
        var m = Machine("vid-bad-keyring");
        InitRecordVault(m);
        var config = m.Config with { VaultId = null, LastHlc = null };
        File.WriteAllText(m.ConfigPath, JsonSerializer.Serialize(config, TswapJsonContext.Default.Config));
        File.WriteAllBytes(Path.Combine(m.VaultDir!, RecordVaultStore.KeyringFileName), [9, 9, 9]);

        Store(m).SaveConfig(config);

        Assert.Equal(JsonSerializer.Serialize(config, TswapJsonContext.Default.Config), File.ReadAllText(m.ConfigPath, Encoding.UTF8));
    }

    [Fact]
    public void SaveConfig_OfAChangedConfig_KeepsVaultId_AndWrites()
    {
        var m = Machine("vid-changed");
        InitRecordVault(m);
        var vaultId = m.Config.VaultId;
        var changed = m.Config with { KeyringSlotId = Convert.ToBase64String(new byte[16]) };

        Store(m).SaveConfig(changed);

        Assert.Equal(changed.KeyringSlotId, m.Config.KeyringSlotId);
        Assert.Equal(vaultId, m.Config.VaultId);
    }

    [Fact]
    public void SlotAcceptIntoASharedFolder_WritesNoSeenFileThere()
    {
        // Brief T61 row 52 (code review r1 M-8): `slot accept --vault-dir` (a detached store over the shared folder).
        var router = Machine("vid-share-router", System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var desktop = Machine("vid-share-desktop");
        _keys.PluggedIn = [];
        router.Ok("", "init", "--tpm");
        var request = desktop.PathOf("request.json");
        var approve = desktop.PathOf("approve.json");
        _keys.PluggedIn = [SerialA];
        desktop.Ok("", "slot", "request", request);
        router.Ok("", "slot", "approve", request, approve);
        desktop.Ok("", "slot", "accept", approve, "--vault-dir", router.VaultDir!);
        Assert.Empty(Directory.GetFiles(router.VaultDir!, "seen-*", SearchOption.AllDirectories));
    }
}
