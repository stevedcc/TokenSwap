using System.Security.Cryptography;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using Xunit;

namespace TswapTests;

/// <summary>
/// #505: <c>init</c> and <c>slot add</c> zero the key material they made: <c>KEK_slot</c>, the slot's private key, the
/// encoded slot payload, their copies of K_v and the recovery key, made or typed. Each buffer is seen filled through
/// <see cref="ReleasedSecrets.Observe"/> and is zero when the command returns.
/// </summary>
public sealed class InitZeroingTests : IDisposable
{
    private const int Serial = 11111111;
    private const int SecondSerial = 22222222;
    private const string Password = "a long enough vault password 47";

    private static readonly string[] NewSlotSecrets = ["new slot KEK_slot", "new slot private key", "slot payload"];

    private readonly FleetMachine _machine = new("init-zero", SimulatedYubiKeyService.WithKeys(Serial, SecondSerial))
    {
        Tpm = RandomNumberGenerator.GetBytes(32),
        SecureEnclave = RandomNumberGenerator.GetBytes(32),
        Fido2Keys = new FakeFido2Keys(),
        Terminal = new FakeTerminal(),
    };

    public InitZeroingTests()
    {
        _machine.Keys.PluggedIn = [Serial];
        _machine.Fido2Keys!.AddKey(33060005, Fido2TestSlots.Aaguid);
        _machine.Terminal!.Enqueue(FakeFido2Keys.DefaultPin, FakeFido2Keys.DefaultPin);
    }

    public void Dispose() => _machine.Dispose();

    /// <summary>Runs <paramref name="run"/> and checks each of <paramref name="expected"/> was released once, filled, and is zero now.</summary>
    private static Dictionary<string, byte[]> AssertZeroed(string[] expected, Action run)
    {
        List<(string What, byte[] Buffer, byte[] Held)> seen = [];
        using (ReleasedSecrets.Observe((what, buffer) => seen.Add((what, buffer, [.. buffer]))))
            run();
        return expected.ToDictionary(what => what, what =>
        {
            var (_, buffer, held) = Assert.Single(seen, s => s.What == what);
            Assert.Contains(held, b => b != 0);
            Assert.All(buffer, b => Assert.Equal(0, b));
            return held;
        });
    }

    [Theory]
    [InlineData("--yubikey")]
    [InlineData("--tpm")]
    [InlineData("--secure-enclave", "--with-touch")]
    [InlineData("--fido2")]
    public void Init_ZeroesEveryKeyItMade(params string[] slot)
    {
        var held = AssertZeroed(["init KEK_slot", "init vault key", "init recovery key", "new slot private key", "slot payload"], () =>
        {
            var (exit, _, stderr) = _machine.Run("", ["init", .. slot, "--no-password"]);
            Assert.True(exit == 0, stderr);
        });

        Assert.Equal([.. held["init vault key"], .. held["new slot private key"]], held["slot payload"]);
    }

    /// <summary>The guided flow with one device: a chip, a YubiKey's OTP slot or a FIDO2 key makes the first slot.</summary>
    [Theory]
    [InlineData("chip", "\n1\ny\n\nn\n")] // Enter, pick, touch yes, recovery (default yes), other machines no
    [InlineData("otp", "\n1\n\nn\n")]
    [InlineData("fido2", "\n1\n\nn\n")]
    public void GuidedInit_ZeroesEveryKeyItMade(string device, string answers)
    {
        using var m = new FleetMachine("guided-zero", SimulatedYubiKeyService.WithKeys(device == "otp" ? [Serial] : []));
        if (device == "chip")
            m.SecureEnclave = RandomNumberGenerator.GetBytes(32);
        if (device == "fido2")
        {
            m.Fido2Keys = new FakeFido2Keys();
            m.Fido2Keys.AddKey(33060005, Fido2TestSlots.Aaguid);
            m.Terminal = new FakeTerminal();
            m.Terminal.Enqueue(FakeFido2Keys.DefaultPin, FakeFido2Keys.DefaultPin);
            m.Os = System.Runtime.InteropServices.OSPlatform.Linux;
        }

        AssertZeroed(["init KEK_slot", "init vault key", "guided init's own vault key", "init recovery key", "new slot private key", "slot payload"], () =>
        {
            var (exit, stdout, stderr) = m.RunOnTerminal(answers, "init", "--no-password");
            Assert.True(exit == 0, stderr + stdout);
        });
    }

    [Fact]
    public void SlotAdd_YubiKey_ZeroesTheNewSlotsKeys()
    {
        InitWithTheFirstKey();
        _machine.Keys.PluggedIn = [Serial, SecondSerial];

        // The unlock zeroes a payload too, so only the new slot's own names are counted here.
        AssertZeroed([.. NewSlotSecrets[..2], "slot add vault key"], () => AssertOk("slot", "add", "--yubikey"));
    }

    [Fact]
    public void SlotAdd_Fido2_ZeroesTheNewSlotsKeys()
    {
        InitWithTheFirstKey();

        AssertZeroed([.. NewSlotSecrets[..2], "slot add vault key"], () => AssertOk("slot", "add", "--fido2"));
    }

    [Theory]
    [InlineData("--tpm")]
    [InlineData("--secure-enclave", "--with-touch")]
    public void SlotAdd_Hardware_ZeroesTheVaultKeyAndTheTypedRecoveryKey(params string[] slot)
    {
        var recoveryKey = RecordVaultTestSupport.RecoveryKeyFrom(_machine.Ok("", "init", "--yubikey", "--no-password"));

        AssertZeroed(["slot add vault key", "typed recovery key"], () =>
            _machine.Ok(recoveryKey + "\n", ["slot", "add", .. slot, "--no-password", "--recovery-key-stdin"]));
    }

    /// <summary>Here the recovery key is read before the check of the own slot, which refuses: the chip was cleared.</summary>
    [Fact]
    public void SlotAdd_WhenTheOwnSlotCantBeChecked_ZeroesTheTypedRecoveryKey()
    {
        var recoveryKey = RecordVaultTestSupport.RecoveryKeyFrom(_machine.Ok($"{Password}\n{Password}\n", "init", "--tpm", "--password"));
        _machine.Tpm = RandomNumberGenerator.GetBytes(32);

        AssertZeroed(["typed recovery key"], () =>
            Assert.NotEqual(0, _machine.Run($"{recoveryKey}\n{Password}\n", "slot", "add", "--tpm", "--password", "--recovery-key-stdin").Exit));
    }

    /// <summary>A key whose slot no longer opens (its slot 2 was programmed again) is enrolled anew, on a path of its own.</summary>
    [Fact]
    public void SlotAdd_ReenrollingAKey_ZeroesEveryKeyItHeld()
    {
        var recoveryKey = RecordVaultTestSupport.RecoveryKeyFrom(_machine.Ok("", "init", "--yubikey", "--no-password"));
        _machine.Keys.ProgramSlot2(Serial, true);

        AssertZeroed([.. NewSlotSecrets[..2], "slot add vault key", "typed recovery key"], () =>
            _machine.Ok(recoveryKey + "\n", "slot", "add", "--yubikey", "--no-password", "--recovery-key-stdin"));
    }

    [Fact]
    public void Init_WithARecoveryKeyFile_ZeroesTheTextWritten()
    {
        var folder = Directory.CreateTempSubdirectory("tswap-init-zero-"); // init refuses the config folder for it
        try
        {
            AssertZeroed(["recovery key file's text", "init recovery key"], () =>
                _machine.Ok("", "init", "--tpm", "--no-password", "--recovery-key-out", Path.Combine(folder.FullName, "recovery.txt")));
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>The guided flow's own K_v is then the password's, which zeroes it (once).</summary>
    [Fact]
    public void GuidedInit_WithAPassword_ZeroesTheKeyDrawnForIt()
    {
        using var m = new FleetMachine("guided-zero", SimulatedYubiKeyService.WithKeys(Serial));

        AssertZeroed(["new password's vault key", "init vault key"], () =>
        {
            var (exit, stdout, stderr) = m.RunOnTerminal($"\n1\n{Password}\n{Password}\n\nn\n", "init", "--password");
            Assert.True(exit == 0, stderr + stdout);
        });
    }

    /// <summary>With a password, init draws K_v before the slot, to key the password's file to it.</summary>
    [Fact]
    public void Init_WithAPassword_ZeroesTheKeyDrawnForIt() =>
        AssertZeroed(["new password's vault key", "init vault key"], () => _machine.Ok($"{Password}\n{Password}\n", "init", "--tpm", "--password"));

    [Fact]
    public void Init_WhenThePasswordIsRefused_ZeroesTheKeyDrawnForIt() =>
        AssertZeroed(["new password's vault key"], () =>
            Assert.NotEqual(0, _machine.Run($"{Password}\nanother-{Password}\n", "init", "--tpm", "--password").Exit));

    [Fact]
    public void NewSlotWrap_ZeroesTheKekAndThePrivateKey_AlsoWhenTheWrapFails()
    {
        var kekSlot = RandomNumberGenerator.GetBytes(32);
        var keyring = new Keyring(KeyringFormat.KeyringFormatVersion, RandomNumberGenerator.GetBytes(KeyringFormat.VaultIdSize), 1, []);
        var slotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
        AssertZeroed(NewSlotSecrets, () => NewSlotWrite.Wrap(RandomNumberGenerator.GetBytes(32), keyring, slotId, kekSlot, [1]));
        Assert.All(kekSlot, b => Assert.Equal(0, b));

        AssertZeroed(NewSlotSecrets, () => Assert.Throws<ArgumentException>(() =>
            NewSlotWrite.Wrap(RandomNumberGenerator.GetBytes(32), keyring, slotId, RandomNumberGenerator.GetBytes(16), [1])));
    }

    /// <summary>The caller never gets the copy of K_v, so the assembly zeroes it; the caller's own K_v stays whole.</summary>
    [Fact]
    public void AssembleKeyring_WhenTheWrapFails_ZeroesItsCopyOfTheVaultKey()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var before = (byte[])vaultKey.Clone();
        var config = new Config([], "", TestTime.Fixed, Backend: HardwareBackend.Tpm);

        var held = AssertZeroed(["unreturned vault key", "new slot private key", "slot payload"], () => Assert.Throws<ArgumentException>(() =>
            InitCommand.AssembleKeyring(RandomNumberGenerator.GetBytes(16), config, includeRecovery: true, vaultKey: vaultKey)));

        Assert.Equal(before, held["unreturned vault key"]);
        Assert.Equal(before, vaultKey);
    }

    [Fact]
    public void AssembleKeyring_ReturnsTheVaultKeyWhole()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);

        var made = InitCommand.AssembleKeyring(RandomNumberGenerator.GetBytes(32),
            new Config([], "", TestTime.Fixed, Backend: HardwareBackend.Tpm), includeRecovery: true, vaultKey: vaultKey);

        Assert.Equal(vaultKey, made.VaultKey);
        Assert.NotSame(vaultKey, made.VaultKey);
    }

    private void InitWithTheFirstKey() => AssertOk("init", "--yubikey", "--no-password");

    private void AssertOk(params string[] args)
    {
        var (exit, _, stderr) = _machine.Run("", args);
        Assert.True(exit == 0, stderr);
    }
}
