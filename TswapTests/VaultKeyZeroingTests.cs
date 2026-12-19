using TswapCli;
using TswapCore;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// Every vault key a command unlocks is zeroed when the command ends (<see cref="CliRunner"/>), whatever opened the
/// vault; <see cref="AgentCommandTests"/> pins the agent's key. Seen through
/// <see cref="CommandContext.VaultKeyTrackedObserver"/>, which gives the array the command received.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class VaultKeyZeroingTests : IDisposable
{
    private readonly List<FleetMachine> _machines = [];
    private readonly List<(byte[] Key, byte[] AsReceived)> _tracked = [];

    public VaultKeyZeroingTests()
    {
        CommandContext.VaultKeyTrackedObserver = key => _tracked.Add((key, key.ToArray()));
    }

    public void Dispose()
    {
        CommandContext.VaultKeyTrackedObserver = null;
        foreach (var m in _machines)
            m.Dispose();
    }

    private FleetMachine Machine(FleetMachine m)
    {
        _machines.Add(m);
        return m;
    }

    private void AssertOneKeyZeroed()
    {
        var (key, asReceived) = Assert.Single(_tracked);
        Assert.Equal(32, key.Length);
        Assert.Contains(asReceived, b => b != 0); // it was a key when the command got it
        Assert.All(key, b => Assert.Equal(0, b));
    }

    [Fact]
    public void YubiKeyUnlock_KeyZeroedWhenTheCommandEnds()
    {
        var m = Machine(new FleetMachine("zero-yk", SimulatedYubiKeyService.WithKeys(SerialA)));
        InitRecordVault(m);
        m.Ok("token-value-1", "ingest", "token");
        _tracked.Clear();

        Assert.Equal("token-value-1", m.Get("token"));

        AssertOneKeyZeroed();
    }

    [Fact]
    public void TpmUnlock_KeyZeroedWhenTheCommandEnds()
    {
        var m = Machine(new FleetMachine("zero-tpm") { Tpm = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32) });
        m.Ok("", "init", "--tpm", "--no-password", "--no-recovery");
        m.Ok("token-value-1", "ingest", "token");
        _tracked.Clear();

        Assert.Equal("token-value-1", m.Get("token"));

        AssertOneKeyZeroed();
    }

    [Fact]
    public void FailedCommand_KeyStillZeroed()
    {
        var m = Machine(new FleetMachine("zero-fail", SimulatedYubiKeyService.WithKeys(SerialA)));
        InitRecordVault(m);
        _tracked.Clear();

        var (exit, _, _) = m.Run("", "get", "no-such-secret");

        Assert.NotEqual(0, exit);
        AssertOneKeyZeroed();
    }
}
