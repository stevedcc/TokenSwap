using System.Security.Cryptography;
using TswapCore;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T5 item 3 (decision 2, issue #152): <c>slot request --tpm</c> and
/// <c>slot request --secure-enclave</c> enrol the joining machine's own hardware through
/// <c>IHardwareEnrolmentService</c> and send the slot's hardware blob in the request; accept builds
/// the slot with that blob. Every machine here is a <see cref="FleetMachine"/> with its own
/// simulated TPM or Secure Enclave key, so a blob sealed on one machine fails on another.
/// </summary>
public class SlotRequestHardwareTests : IDisposable
{
    /// <summary>Brief T74: every machine of this class runs on one fixed clock (tests never use the real clock).</summary>
    private readonly SettableClock _clock = new(new DateTimeOffset(2026, 12, 4, 10, 0, 0, TimeSpan.Zero));

    private const int SerialA = 11111111;

    private readonly SimulatedYubiKeyService _keys = SimulatedYubiKeyService.WithKeys(SerialA);
    private readonly List<FleetMachine> _machines = [];
    private readonly FleetMachine _router;

    public SlotRequestHardwareTests()
    {
        _keys.PluggedIn = [];
        _router = Machine("router", tpm: RandomNumberGenerator.GetBytes(32));
    }

    public void Dispose()
    {
        foreach (var m in _machines) m.Dispose();
    }

    private FleetMachine Machine(string name, byte[]? tpm = null, byte[]? secureEnclave = null)
    {
        var m = new FleetMachine(name, _keys) { Time = _clock, Tpm = tpm, SecureEnclave = secureEnclave };
        _machines.Add(m);
        return m;
    }

    private void RouterVault()
    {
        _router.Ok("", "init", "--tpm");
        _router.Ok("router-pw\nrouter-pw\n", "add", "router");
    }

    /// <summary>request (joiner, with <paramref name="flags"/>) → approve (router) → accept (joiner) → merge (router).</summary>
    private void Join(FleetMachine joiner, params ReadOnlySpan<string> flags)
    {
        var request = joiner.PathOf("request.json");
        var approve = joiner.PathOf("approve.json");
        joiner.Ok("", ["slot", "request", .. flags, request]);
        _router.Ok("", "slot", "approve", request, approve);
        joiner.Ok("", "slot", "accept", approve);
        _router.Ok("", "slot", "merge", approve + ".receipt.json");
        // v0 carries no secrets: accept makes an empty secrets file; take the router's (brief T16-S1:
        // after converting the accepted classic vault, the router's record files).
        RecordVaultTestSupport.ConvertAndTakeRecords(joiner, _router);
    }

    /// <summary>
    /// Puts <paramref name="copyOf"/>'s vault files on a fresh machine that has only the given
    /// hardware (no YubiKey plugged in) and runs <c>get router</c> there.
    /// </summary>
    private (int Exit, string Out, string Err) GetOnACopy(FleetMachine copyOf, byte[]? tpm = null, byte[]? secureEnclave = null)
    {
        var m = Machine("copy", tpm, secureEnclave);
        copyOf.CopyVaultTo(m);
        return m.Run("", "get", "router");
    }

    /// <summary>
    /// Review IMPORTANT 2+3: a copy of another machine's config.json is not opened with this
    /// machine's TPM / Secure Enclave (no foreign-blob tries); the error says what to do.
    /// </summary>
    private static void AssertForeignConfigRefused((int Exit, string Out, string Err) result)
    {
        Assert.NotEqual(0, result.Exit);
        Assert.DoesNotContain("router-pw", result.Out);
        Assert.Contains("belongs to another machine or its hardware is unavailable", result.Err);
        Assert.Contains("slot merge", result.Err);
    }

    [Fact]
    public void ASecondTpmMachineJoins_EachOwnConfigHasBothSlots_AndOpensWithItsOwnTpm()
    {
        RouterVault();
        var server = Machine("server", tpm: RandomNumberGenerator.GetBytes(32));

        Join(server, "--tpm");

        var config = server.Config;
        Assert.Equal(HardwareBackend.Tpm, config.Backend);
        Assert.Null(config.PendingSlotId);
        Assert.Null(config.PendingSlotHwBlob);
        var own = server.Keyring.Slots.Single(s => Convert.ToBase64String(s.SlotId) == config.KeyringSlotId);
        Assert.NotNull(own.HwBlob);
        Assert.False(YubiKeySlotBlob.IsYubiKeyBlob(own.HwBlob));
        // Each machine's own config holds both TPM slots (the router's after merging the receipt).
        Assert.Equal(server.Keyring.Slots.Select(s => s.SlotId), _router.Keyring.Slots.Select(s => s.SlotId));

        // Each own config opens with its own TPM.
        Assert.Equal("router-pw", _router.Get("router"));
        Assert.Equal("router-pw", server.Get("router"));
        // Another machine's config on a TPM machine: the clear error, not a foreign-blob try.
        AssertForeignConfigRefused(GetOnACopy(_router, tpm: server.Tpm));
        AssertForeignConfigRefused(GetOnACopy(server, tpm: _router.Tpm));
        AssertForeignConfigRefused(GetOnACopy(_router, tpm: RandomNumberGenerator.GetBytes(32)));
        Assert.Empty(_keys.Challenges);
    }

    [Fact]
    public void TheRequestCarriesTheSealedBlob_AndTouchesNoYubiKey()
    {
        RouterVault();
        var server = Machine("server", tpm: RandomNumberGenerator.GetBytes(32));
        var requestPath = server.PathOf("request.json");

        var stdout = server.Ok("", "slot", "request", "--tpm", requestPath);

        var request = SlotEnrolmentFileCodec.DeserializeRequest(File.ReadAllText(requestPath));
        Assert.Equal(HardwareBackend.Tpm, request.Backend);
        Assert.Equal(server.Config.PendingSlotHwBlob, request.HwBlob);
        Assert.Equal(HardwareBackend.Tpm, server.Config.Backend);
        Assert.Contains("fingerprint", stdout);
        Assert.Empty(_keys.Challenges);

        var approveOut = _router.Ok("", "slot", "approve", requestPath, server.PathOf("approve.json"));
        Assert.Contains("TPM", approveOut);
        var approve = SlotEnrolmentFileCodec.DeserializeApprove(File.ReadAllText(server.PathOf("approve.json")));
        Assert.Equal(HardwareBackend.Tpm, approve.NewSlotBackend);
        Assert.Equal(request.HwBlob, approve.NewSlotHwBlob);
    }

    [Fact]
    public void ASecureEnclaveMachineJoins_TheSameWay()
    {
        RouterVault();
        var mac = Machine("mac", secureEnclave: RandomNumberGenerator.GetBytes(32));

        Join(mac, "--secure-enclave", "--with-touch");

        Assert.Equal(HardwareBackend.SecureEnclave, mac.Config.Backend);
        Assert.True(mac.Config.RequiresTouch);
        Assert.Equal(mac.Keyring.Slots.Select(s => s.SlotId), _router.Keyring.Slots.Select(s => s.SlotId));
        Assert.Equal("router-pw", mac.Get("router"));
        Assert.Equal("router-pw", _router.Get("router"));
        AssertForeignConfigRefused(GetOnACopy(_router, secureEnclave: mac.SecureEnclave));
        AssertForeignConfigRefused(GetOnACopy(mac, tpm: _router.Tpm));
    }

    [Fact]
    public void AKeyringWithYubiKeyTpmAndSecureEnclaveSlots_EachOwnConfigOpens_AndTheYubiKeyOpensAnyCopy()
    {
        RouterVault();
        var server = Machine("server", tpm: RandomNumberGenerator.GetBytes(32));
        var mac = Machine("mac", secureEnclave: RandomNumberGenerator.GetBytes(32));
        var desktop = Machine("desktop");
        Join(server, "--tpm");
        Join(mac, "--secure-enclave", "--with-touch");
        _keys.PluggedIn = [SerialA];
        Join(desktop);
        _keys.PluggedIn = [];

        Assert.Equal(5, _router.Keyring.Slots.Count); // router, recovery, server, mac, desktop
        Assert.Equal("router-pw", _router.Get("router"));
        Assert.Equal("router-pw", server.Get("router"));
        Assert.Equal("router-pw", mac.Get("router"));
        AssertForeignConfigRefused(GetOnACopy(_router, tpm: server.Tpm));
        AssertForeignConfigRefused(GetOnACopy(_router, secureEnclave: mac.SecureEnclave));
        // A YubiKey slot is portable (it can't be forged without the key): any copy, any machine.
        _keys.PluggedIn = [SerialA];
        var (exit, stdout, stderr) = GetOnACopy(_router, tpm: server.Tpm);
        Assert.True(exit == 0, stderr);
        Assert.Equal("router-pw", stdout.Trim());
    }

    [Fact]
    public void APendingSlotWithoutItsBlob_LocatorGivesATswapException()
    {
        // Review minor: a PendingSlotId with a null blob is a TswapException, never ArgumentNullException.
        var pending = new Config([], "", TestTime.Fixed, Backend: HardwareBackend.Tpm,
            PendingSlotId: Convert.ToBase64String(new byte[16]));

        var ex = Assert.Throws<TswapException>(() => TswapCore.Vault.HardwareBlobLocator.Read(pending, HardwareBackend.Tpm));

        Assert.Contains("pending", ex.Message);
        Assert.Contains("slot request", ex.Message);
    }

    [Theory]
    [InlineData(null, "no hardware blob")]
    [InlineData("not base64!!", "not valid base64")]
    public void AcceptWithADamagedPendingTpmBlob_IsAnActionableTswapError(string? blob, string expected)
    {
        RouterVault();
        var server = Machine("server", tpm: RandomNumberGenerator.GetBytes(32));
        server.Ok("", "slot", "request", "--tpm", server.PathOf("request.json"));
        _router.Ok("", "slot", "approve", server.PathOf("request.json"), server.PathOf("approve.json"));
        File.WriteAllText(server.ConfigPath, System.Text.Json.JsonSerializer.Serialize(
            server.Config with { PendingSlotHwBlob = blob }, TswapJsonContext.Default.Config));
        var before = server.ConfigText;

        var (exit, _, stderr) = server.Run("", "slot", "accept", server.PathOf("approve.json"));

        Assert.NotEqual(0, exit);
        Assert.Contains(expected, stderr);
        Assert.Contains("slot request", stderr);
        Assert.DoesNotContain("pair", stderr);
        Assert.Equal(before, server.ConfigText);
    }

    [Fact]
    public void APendingBlobWithoutAPendingSlot_NeverOpensAsAClassicVault()
    {
        // A config with the pending blob but no PendingSlotId (hand-edited or half-cleared) must
        // not let the unsealed KEK_slot be used as a classic vault's master key.
        var server = Machine("server", tpm: RandomNumberGenerator.GetBytes(32));
        server.Ok("", "slot", "request", "--tpm", server.PathOf("request.json"));
        var halfCleared = server.Config with { PendingSlotId = null };
        File.WriteAllText(server.ConfigPath, System.Text.Json.JsonSerializer.Serialize(halfCleared, TswapJsonContext.Default.Config));

        var (exit, stdout, stderr) = server.Run("", "names");

        Assert.NotEqual(0, exit);
        Assert.Contains("no sealed key", stderr);
        Assert.False(File.Exists(server.SecretsPath));
        Assert.DoesNotContain("No secrets", stdout);
    }

    [Theory]
    [InlineData("--tpm", "--secure-enclave")]
    [InlineData("--secure-enclave", "--tpm")]
    [InlineData("--tpm", "--tpm")]
    [InlineData("--yubikey")]
    public void BadFlags_AreAUsageError_AndWriteNothing(params string[] flags)
    {
        var server = Machine("server", tpm: RandomNumberGenerator.GetBytes(32));
        var requestPath = server.PathOf("request.json");

        var (exit, _, stderr) = server.Run("", ["slot", "request", .. flags, requestPath]);

        Assert.NotEqual(0, exit);
        Assert.Contains("Usage:", stderr);
        Assert.Contains("--tpm", stderr);
        Assert.False(File.Exists(requestPath));
        Assert.False(File.Exists(server.ConfigPath));
    }

    [Fact]
    public void AcceptWithAnotherMachinesBlob_Fails()
    {
        RouterVault();
        var server = Machine("server", tpm: RandomNumberGenerator.GetBytes(32));
        var other = Machine("other", tpm: RandomNumberGenerator.GetBytes(32));
        var request = server.PathOf("request.json");
        var approve = server.PathOf("approve.json");
        server.Ok("", "slot", "request", "--tpm", request);
        other.Ok("", "slot", "request", "--tpm", other.PathOf("request.json"));
        _router.Ok("", "slot", "approve", request, approve);
        var file = SlotEnrolmentFileCodec.DeserializeApprove(File.ReadAllText(approve));
        var otherBlob = SlotEnrolmentFileCodec.DeserializeRequest(File.ReadAllText(other.PathOf("request.json"))).HwBlob;
        File.WriteAllText(approve, SlotEnrolmentFileCodec.SerializeApprove(file with { NewSlotHwBlob = otherBlob }));
        var pending = server.ConfigText;

        var (exit, _, stderr) = server.Run("", "slot", "accept", approve);

        Assert.NotEqual(0, exit);
        Assert.Contains("does not match this machine's pending request", stderr);
        Assert.Equal(pending, server.ConfigText);
    }

    [Fact]
    public void ARequestNamingTpmWithAYubiKeyBlob_IsRefused()
    {
        var request = new SlotRequestFile(SlotRequestFile.CurrentFormatVersion,
            Convert.ToBase64String(new byte[16]), Convert.ToBase64String(new byte[32]),
            Convert.ToBase64String(YubiKeySlotBlob.Create(SerialA, true).Encode()), HardwareBackend.Tpm,
            CreatedAt: 1_796_378_400, ValidForSeconds: 604_800);

        var ex = Assert.Throws<TswapException>(() =>
            SlotEnrolmentFileCodec.DeserializeRequest(SlotEnrolmentFileCodec.SerializeRequest(request)));
        Assert.Contains("YubiKey", ex.Message);
    }

    [Fact]
    public void ARequestWithAnOversizeTpmBlob_IsRefused()
    {
        var request = new SlotRequestFile(SlotRequestFile.CurrentFormatVersion,
            Convert.ToBase64String(new byte[16]), Convert.ToBase64String(new byte[32]),
            Convert.ToBase64String(new byte[KeyringFormat.MaxHwBlobSize + 1]), HardwareBackend.Tpm,
            CreatedAt: 1_796_378_400, ValidForSeconds: 604_800);

        var ex = Assert.Throws<TswapException>(() =>
            SlotEnrolmentFileCodec.DeserializeRequest(SlotEnrolmentFileCodec.SerializeRequest(request)));
        Assert.Contains($"{KeyringFormat.MaxHwBlobSize}-byte limit", ex.Message);
    }

    [Fact]
    public void ATpmRequestWithoutABlob_IsRefusedByApprove()
    {
        RouterVault();
        var request = _router.PathOf("request.json");
        File.WriteAllText(request, SlotEnrolmentFileCodec.SerializeRequest(new SlotRequestFile(
            SlotRequestFile.CurrentFormatVersion, Convert.ToBase64String(new byte[16]),
            Convert.ToBase64String(new byte[32]), HwBlob: null, Backend: HardwareBackend.Tpm,
            CreatedAt: 1_796_378_400, ValidForSeconds: 604_800)));

        var (exit, _, stderr) = _router.Run("", "slot", "approve", request, _router.PathOf("approve.json"));

        Assert.NotEqual(0, exit);
        Assert.Contains("no hardware blob", stderr);
        Assert.False(File.Exists(_router.PathOf("approve.json")));
    }
}
