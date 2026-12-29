using System.Text;
using TswapCore;
using TswapCore.Broker;
using TswapCore.Vault;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T8 fix round 1, item 5 (owner decision: "keep as little data unlocked for as short a time
/// as possible"): the broker reads one record of a record-store vault per request, never the
/// whole database, and serve refuses a classic vault.
/// </summary>
public class BrokerVaultReadTests : IDisposable
{
    private readonly FleetMachine _m = new("brokerrec") { Tpm = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32) };

    public void Dispose() => _m.Dispose();

    private VaultUnlocker Unlocker(byte[]? tpm = null) =>
        new(_m.Keys, overrideKey: null, additionalBackends: [new SimulatedHardwareService(HardwareBackend.Tpm, tpm ?? _m.Tpm!)]);

    /// <summary>A TPM vault with <paramref name="count"/> secrets s0..sN, migrated to a record store.</summary>
    private RecordVaultStore RecordVault(int count)
    {
        _m.Ok("", "init", "--tpm", "--no-recovery"); // brief T16-S1: init makes the record vault itself
        for (var i = 0; i < count; i++)
            _m.Ok($"value-{i}\n", "ingest", "s" + i);
        return Assert.IsType<RecordVaultStore>(VaultStores.Open(_m.Dir));
    }

    [UnixFact]
    public void ARequest_DecryptsExactlyOneRecord_OfFifty()
    {
        var store = RecordVault(50);
        List<string> decrypted = [];
        store.RecordDecrypted = decrypted.Add;
        var source = new VaultBrokerSecretSource(store, Unlocker());

        using (var secret = source.Read("s17"))
            Assert.Equal("value-17", Encoding.UTF8.GetString(secret.Value));
        Assert.Single(decrypted);
        using (var secret = source.Read("s42"))
            Assert.Equal("value-42", Encoding.UTF8.GetString(secret.Value));
        Assert.Equal(2, decrypted.Count);
        Assert.NotEqual(decrypted[0], decrypted[1]);
    }

    [UnixFact]
    public void AMissingSecret_DecryptsNothing()
    {
        var store = RecordVault(3);
        List<string> decrypted = [];
        store.RecordDecrypted = decrypted.Add;

        Assert.Throws<BrokerSecretException>(() => new VaultBrokerSecretSource(store, Unlocker()).Read("missing"));
        Assert.Empty(decrypted);
    }

    [UnixFact]
    public void AnUnreadableTargetRecord_FailsClosed_AndNoOtherRecordIsRead()
    {
        var store = RecordVault(5);
        var key = Unlocker().Unlock(store.LoadConfig(), _ => 0);
        var target = Path.Combine(store.RecordsDir, TswapCore.Keyring.FilenameHasher.ComputeFilename(
            TswapCore.Keyring.RecordKeyDerivation.DeriveNamesKey(key), "s2"));
        var bytes = File.ReadAllBytes(target);
        bytes[^1] ^= 0xFF; // tampered: fails authentication
        File.WriteAllBytes(target, bytes);
        List<string> decrypted = [];
        store.RecordDecrypted = decrypted.Add;

        var ex = Assert.Throws<BrokerSecretException>(() => new VaultBrokerSecretSource(store, Unlocker()).Read("s2"));

        Assert.Contains("can't be read", ex.Message);
        Assert.Equal([Path.GetFileName(target)], decrypted);
    }

    [UnixFact]
    public void AnUnlockThatFails_IsAnUnlockFailure()
    {
        var store = RecordVault(1);
        Assert.Throws<BrokerUnlockException>(() => new VaultBrokerSecretSource(store, Unlocker(new byte[32])).Read("s0"));
    }

    // The vault key itself can't be seen from outside the three reads (the unlocker hands out a fresh array each
    // time), so the zeroing is pinned on the one helper all three run through.

    [UnixFact]
    public void WithUnlockedVault_ZeroesTheKey_OnceTheReadHasReturned()
    {
        var store = RecordVault(1);
        byte[]? seen = null;
        var wasUsable = false;

        var value = UnlockedVaultRead.WithUnlockedVault(store, Unlocker(), password: null, TimeSpan.FromSeconds(5), key =>
        {
            seen = key;
            wasUsable = key.AsSpan().ContainsAnyExcept((byte)0);
            return UnlockedVaultRead.ReadRecord(store, "s0", key);
        });

        Assert.Equal("value-0", Encoding.UTF8.GetString(value!));
        Assert.True(wasUsable);
        Assert.Equal(new byte[seen!.Length], seen);
    }

    [UnixFact]
    public void WithUnlockedVault_ZeroesTheKey_WhenTheReadThrows_AfterTheReadsOwnCleanUp()
    {
        var store = RecordVault(1);
        byte[]? seen = null;
        var usableInTheReadsCatch = false;
        var thrown = new InvalidOperationException("the read failed");

        var ex = Assert.Throws<InvalidOperationException>(() =>
            UnlockedVaultRead.WithUnlockedVault<int>(store, Unlocker(), password: null, TimeSpan.FromSeconds(5), key =>
            {
                seen = key;
                try
                {
                    throw thrown;
                }
                catch
                {
                    // ReadMany's clean-up of what it had read runs here: the key is zeroed only after it.
                    usableInTheReadsCatch = key.AsSpan().ContainsAnyExcept((byte)0);
                    throw;
                }
            }));

        Assert.Same(thrown, ex); // not an unlock failure, and not wrapped
        Assert.True(usableInTheReadsCatch);
        Assert.Equal(new byte[seen!.Length], seen);
    }

    [UnixFact]
    public void WithUnlockedVault_AFailedUnlock_NeverRunsTheRead()
    {
        var store = RecordVault(1);
        var ran = false;

        Assert.Throws<BrokerUnlockException>(() =>
            UnlockedVaultRead.WithUnlockedVault(store, Unlocker(new byte[32]), password: null, TimeSpan.FromSeconds(5), _ => ran = true));

        Assert.False(ran);
    }

    [UnixFact]
    public void Serve_OnAClassicVault_RefusesToStart_NamingTheMigration()
    {
        // Brief T16-S1: a classic vault as 0.1's init --tpm made it (init makes record vaults now); the
        // route is added first, since broker route add opens the vault too.
        var initOutput = _m.Ok("", "init", "--tpm");
        _m.Ok("", "broker", "route", "add", "api", "--upstream", "https://a.example", "--auth", "bearer", "--secret", "k", "--path", "");
        ClassicVaultTestSupport.FoldIntoClassicKeyringVault(_m.Dir, initOutput);

        var (exit, _, err) = _m.Run("", "broker", "serve");

        Assert.NotEqual(0, exit);
        Assert.Contains("sudo tswap migrate --to-records", err);
    }

    [UnixFact("no identity switch on Windows")]
    public void BrokerSetup_MigrateAsRootIntoTheVaultUsersFolder_WritesEverythingAsThatUser()
    {
        // BROKER.md's setup step: `sudo TSWAP_CONFIG_DIR=/home/vault/.config/tswap tswap migrate
        // --to-records`, run as root on the vault user's folder (T5's DirectoryOwnerMatcher).
        // Brief T16-S1: a classic TPM keyring vault as 0.1's init made it (init makes record vaults now).
        var (vaultKey, _) = ClassicVaultTestSupport.CreateKeyringVault(_m, "--tpm");
        new Storage(_m.Dir).SaveSecrets(new SecretsDb(new Dictionary<string, Secret> { ["tok"] = new("value", DateTime.UtcNow, DateTime.UtcNow) }), vaultKey);
        var root = new FileOwnershipTests.FakeOwnership(privileged: true, euid: 0); // the folder is uid 1000's
        _m.Ownership = new DirectoryOwnerMatcher(root);

        _m.Ok("", "migrate", "--to-records");

        var paths = root.Switches.Select(x => x.Path).ToList();
        Assert.All(root.Switches, x => Assert.Equal((1000u, 1001u), (x.Uid, x.Gid)));
        Assert.Contains(paths, p => p.Contains("vault.tmp-") && p.EndsWith("/keyring", StringComparison.Ordinal));
        Assert.Contains(paths, p => p.Contains("vault.tmp-") && p.Contains("/records/"));
        Assert.Contains(Path.GetFullPath(_m.VaultDir!), paths);   // the rename into place
        Assert.Contains(Path.GetFullPath(_m.ConfigPath), paths);  // config.json rewritten
        Assert.IsType<RecordVaultStore>(VaultStores.Open(_m.Dir));
    }
}
