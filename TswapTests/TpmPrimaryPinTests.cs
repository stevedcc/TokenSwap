using System.Runtime.Versioning;
using System.Security.Cryptography;
using TswapCli;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using TswapCore.Vault.Interop;
using TswapCore.VaultPassword;
using Xunit;

namespace TswapTests;

/// <summary>
/// #502: the storage primary's name, read from what <c>tpm2_createprimary</c> printed, is pinned in new Linux TPM slots
/// and beside config.json for older ones, and an unseal checks it before anything goes to the TPM. The swtpm counterpart
/// is <see cref="LinuxTpmPrimaryPinTests"/>.
/// </summary>
public class TpmPrimaryNameTests
{
    // From swtpm: the key tpm2_createprimary printed and the name tpm2_readpublic gave for it.
    private const string EccOutput = """
        name-alg:
          value: sha256
          raw: 0xb
        sym-keybits: 128
        x: 83848adb497addcd5fbf16604a1d0a724454ea8f123b2da3994fe524248640c3
        y: 6a5c8d17407019a867268c38c7bdd1d28d1e3376ecdc72ea9e71d62040fcfecb

        """;

    [Fact]
    public void Ecc_IsTheNameTheTpmGives() =>
        Assert.Equal("000bb1412403b3bbc9aface0944b34e2376dcd00f8661f12136794abf95307fedadc",
            Convert.ToHexStringLower(TpmPrimaryName.FromCreatePrimary(EccOutput, eccPrimary: true)!));

    [Theory]
    [InlineData("")]
    [InlineData("x: 00\n")]
    [InlineData("x: 00\ny: 0\n")]
    [InlineData("x: 00\ny: zz\n")]
    [InlineData("x: 00\ny: 00\ny: 01\n")]
    [InlineData("x: 000000000000000000000000000000000000000000000000000000000000000000\ny: 00\n")]
    public void Unreadable_IsNull(string stdout) => Assert.Null(TpmPrimaryName.FromCreatePrimary(stdout, eccPrimary: true));

    [Fact]
    public void AnotherKindOfKey_IsNull()
    {
        Assert.Null(TpmPrimaryName.FromCreatePrimary(EccOutput, eccPrimary: false));
        Assert.Null(TpmPrimaryName.FromCreatePrimary($"rsa: {new string('a', 510)}\n", eccPrimary: false));
        Assert.NotNull(TpmPrimaryName.FromCreatePrimary($"rsa: {new string('a', 512)}\n", eccPrimary: false));
    }

    [Theory]
    [InlineData(false, 0x06)]
    [InlineData(true, 0x07)]
    public void PinnedBlob_RoundTrips(bool password, byte flags)
    {
        byte[] package = [5, 0, 0, 0, 1, 2, 3, 4, 5, 6];
        var name = RandomNumberGenerator.GetBytes(TpmPrimaryName.Size);

        var blob = TpmSlotBlob.WrapPinned(package, name, password);

        Assert.Equal([.. "TSTP"u8, 1, flags, .. name, .. package], blob);
        Assert.Equal(name, TpmSlotBlob.PrimaryName(blob));
        var split = TpmSlotBlob.Split(blob);
        Assert.Equal((password, true), (split.Password, split.EccPrimary));
        Assert.Equal(package, split.Package);
        Assert.True(TpmSlotBlob.SealedUnderEccPrimary(blob));
        Assert.Equal(HardwareSlotKind.LinuxTpmEcc, HardwareSlotKinds.Classify(blob));
        // Cut after the name: corrupt for an unlock and for `slots` alike.
        var cut = blob[..(6 + TpmPrimaryName.Size)];
        Assert.Equal(SlotPassword.CorruptText, Assert.Throws<TswapException>(() => TpmSlotBlob.Split(cut)).Message);
        Assert.Equal(HardwareSlotKind.TpmPlatformNotRecorded, HardwareSlotKinds.Classify(cut));
    }
}

[SupportedOSPlatform("linux")]
public sealed class TpmPrimaryPinTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("tswap-test-pins-").FullName;
    private readonly StringWriter _warnings = new();
    private readonly FakeTpm2Tools _tpm = new();
    private readonly IDisposable _runner;

    public TpmPrimaryPinTests() => _runner = Tpm2ToolsInterop.UseRunner(_tpm.Run);

    public void Dispose()
    {
        _runner.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private string PinFile => Path.Combine(_dir, TpmPrimaryPins.FileName);

    private LinuxTpmHardwareService Service() =>
        new(_warnings, () => null, () => new TpmPrimaryPins(_dir, DirectoryOwnerMatcher.Default, _warnings));

    private static Config ConfigWith(byte[] blob) =>
        new([], "", TestTime.Fixed, Backend: HardwareBackend.Tpm, TpmSealedKey: Convert.ToBase64String(blob));

    private byte[] Unlock(byte[] blob) => Service().Unlock(ConfigWith(blob), _ => 0, password: null);

    private void AnotherTpmAnswers() => _tpm.PrimaryOutput = FakeTpm2Tools.DefaultPrimaryOutput("ecc256", 'c');

    // Nothing after the primary: no session salted to that key, no package loaded, no auth sent.
    private void AssertStoppedAtThePrimary(int callsBefore) =>
        Assert.All(_tpm.Calls.Skip(callsBefore), c => Assert.Contains(c.Command, new[] { "tpm2_getcap", "tpm2_flushcontext", "tpm2_createprimary" }));

    /// <summary>A slot as 0.4.0 made it, with the key it holds.</summary>
    private static (byte[] Key, byte[] Blob) OldSlot()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        return (key, TpmSlotBlob.Wrap(Tpm2ToolsInterop.Seal(key), TpmSlotBlob.EccPrimary));
    }

    [LinuxFact]
    public void NewSlot_HoldsTheName_AndOpensWithoutAPinFile()
    {
        var (kek, blob) = Service().Enrol(password: null);

        Assert.Equal(TpmPrimaryName.FromCreatePrimary(FakeTpm2Tools.DefaultPrimaryOutput("ecc256"), eccPrimary: true), TpmSlotBlob.PrimaryName(blob));
        Assert.Equal(kek, Unlock(blob));
        Assert.False(File.Exists(PinFile));
        Assert.Equal("", _warnings.ToString());
    }

    [LinuxFact]
    public void NewSlot_AnotherKeyAnswers_IsRefusedBeforeAnythingIsSent()
    {
        var (_, blob) = Service().Enrol(password: null);
        AnotherTpmAnswers();
        var before = _tpm.Calls.Count;

        Assert.Equal(Tpm2ToolsInterop.OtherPrimaryText, Assert.Throws<TswapException>(() => Unlock(blob)).Message);
        AssertStoppedAtThePrimary(before);
    }

    [LinuxFact]
    public void PasswordSlot_AnotherKeyAnswers_IsRefusedBeforeThePasswordIsSent()
    {
        using var password = StretchedPassword.FromBytes(RandomNumberGenerator.GetBytes(32));
        var (_, blob) = Service().Enrol(password);
        AnotherTpmAnswers();
        var before = _tpm.Calls.Count;

        Assert.Equal(Tpm2ToolsInterop.OtherPrimaryText,
            Assert.Throws<TswapException>(() => Service().Unlock(ConfigWith(blob), _ => 0, () => password.Clone())).Message);
        AssertStoppedAtThePrimary(before);
    }

    [LinuxFact]
    public void OldSlot_IsPinnedAtItsFirstUnlock_AndCheckedAfterwards()
    {
        var (key, blob) = OldSlot();

        Assert.Equal(key, Unlock(blob));
        Assert.True(File.Exists(PinFile));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(PinFile));
        Assert.Equal(key, Unlock(blob));

        AnotherTpmAnswers();
        var before = _tpm.Calls.Count;
        Assert.Equal(Tpm2ToolsInterop.OtherPrimaryText, Assert.Throws<TswapException>(() => Unlock(blob)).Message);
        AssertStoppedAtThePrimary(before);
        Assert.Equal("", _warnings.ToString());
    }

    /// <summary>The service <c>tswap</c> itself uses (the composition root's, no test double) pins in its store's config folder.</summary>
    [LinuxFact]
    public void OldSlot_IsPinnedBesideConfigJson_ByTheRealService()
    {
        var (key, blob) = OldSlot();
        var scope = new VaultOwnerScope(() => new Storage(_dir, DirectoryOwnerMatcher.Default));
        byte[] UnlockForReal() => Assert.Single(HardwareServices.UnlockBackendsWarningTo(testKey: null, scope, _warnings), b => b.Backend == HardwareBackend.Tpm)
            .Unlock(ConfigWith(blob), _ => 0, password: null);

        Assert.Equal(key, UnlockForReal());
        Assert.True(File.Exists(PinFile));

        AnotherTpmAnswers();
        Assert.Equal(Tpm2ToolsInterop.OtherPrimaryText, Assert.Throws<TswapException>(UnlockForReal).Message);
    }

    [LinuxFact]
    public void OldSlot_AFailedUnlockPinsNothing()
    {
        var (_, blob) = OldSlot();
        _tpm.FailLoad = true;

        Assert.Throws<TswapException>(() => Unlock(blob));

        Assert.False(File.Exists(PinFile));
    }

    [LinuxFact]
    public void TwoOldSlots_EachKeepTheirPin()
    {
        var (_, first) = OldSlot();
        var (_, second) = OldSlot();
        Unlock(first);
        Unlock(second);

        AnotherTpmAnswers();

        Assert.Throws<TswapException>(() => Unlock(first));
        Assert.Throws<TswapException>(() => Unlock(second));
    }

    [LinuxTheory]
    [InlineData("not json")]
    [InlineData("""{"Pins":[{"Package":"aa","Name":"bb"}]}""")]
    [InlineData("""{"Pins":[null]}""")]
    [InlineData("null")]
    public void DamagedPinFile_IsSaid_AndTheSlotIsPinnedAgain(string content)
    {
        var (key, blob) = OldSlot();
        File.WriteAllText(PinFile, content);

        Assert.Equal(key, Unlock(blob));

        Assert.Contains($"Warning: {PinFile} can't be read", _warnings.ToString());
        AnotherTpmAnswers();
        Assert.Equal(Tpm2ToolsInterop.OtherPrimaryText, Assert.Throws<TswapException>(() => Unlock(blob)).Message);
    }

    [LinuxFact]
    public void UnreadableKey_RefusesAPinnedSlotAndANewOne_ButOpensAnUnpinnedOneWithANote()
    {
        var (_, pinned) = Service().Enrol(password: null);
        var (key, old) = OldSlot();
        _tpm.PrimaryOutput = "something else\n";

        var before = _tpm.Calls.Count;
        Assert.Equal(Tpm2ToolsInterop.UncheckablePrimaryText, Assert.Throws<TswapException>(() => Unlock(pinned)).Message);
        Assert.Equal(Tpm2ToolsInterop.UnreadablePrimaryText, Assert.Throws<TswapException>(() => Service().Enrol(password: null)).Message);
        AssertStoppedAtThePrimary(before);

        Assert.Equal(key, Unlock(old));
        Assert.Contains(LinuxTpmHardwareService.UnreadablePrimaryNote, _warnings.ToString());
        Assert.False(File.Exists(PinFile));
    }
}

/// <summary>#502 against a TPM (swtpm): the name computed from the output is the one the TPM gives.</summary>
[SupportedOSPlatform("linux")]
[Trait("Category", "Tpm")]
[Collection(TpmDeviceCollection.Name)]
public class LinuxTpmPrimaryPinTests
{
    [TpmFact]
    public void Name_IsTheTpmsOwn_ForBothTemplates()
    {
        foreach (var ecc in new[] { true, false })
        {
            byte[]? name = null;
            using (Tpm2ToolsInterop.UseRunner((command, args, stdin, started) =>
            {
                var run = Tpm2ToolsInterop.RunProcess(command, args, stdin, started);
                if (command == "tpm2_createprimary")
                {
                    var context = args[args.ToList().IndexOf("-c") + 1];
                    var nameFile = Path.Combine(Path.GetDirectoryName(context)!, "test-name.bin");
                    var read = TpmTestTools.Run("tpm2_readpublic", null, "-c", context, "-n", nameFile);
                    Assert.True(read.Exit == 0, read.Stderr);
                    name = File.ReadAllBytes(nameFile);
                    TpmTestTools.Run("tpm2_flushcontext", null, "-t");
                }
                return run;
            }))
            {
                var key = RandomNumberGenerator.GetBytes(32);
                var package = ecc ? Tpm2ToolsInterop.Seal(key) : TpmTestTools.V020Seal(key, null);
                Assert.Equal(key, Tpm2ToolsInterop.Unseal(package, ecc, null, null, out var seen, out var wasChecked));
                Assert.Equal(name, seen);
                Assert.False(wasChecked);
                Assert.Equal(key, Tpm2ToolsInterop.Unseal(package, ecc, null, seen, out _, out wasChecked));
                Assert.True(wasChecked);
                seen![^1] ^= 1;
                Assert.Equal(Tpm2ToolsInterop.OtherPrimaryText,
                    Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Unseal(package, ecc, null, seen, out _, out _)).Message);
            }
        }
    }
}
