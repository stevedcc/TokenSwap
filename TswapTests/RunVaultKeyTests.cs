using System.Security.Cryptography;
using TswapCli;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// <c>run</c> holds no vault key while its child runs: the key is zeroed before the child starts, whatever opened the
/// vault (<see cref="AgentCommandTests"/> has the agent's key). Seen through
/// <see cref="CommandContext.VaultKeyTrackedObserver"/>, which gives the array <c>run</c> received, read at the moment
/// the runner starts the child.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class RunVaultKeyTests : IDisposable
{
    private readonly List<FleetMachine> _machines = [];
    private readonly List<(byte[] Key, byte[] AsReceived)> _tracked = [];
    private readonly RecordingPty _pty = new();

    public void Dispose()
    {
        CommandContext.VaultKeyTrackedObserver = null;
        foreach (var m in _machines)
            m.Dispose();
    }

    private void AssertKeyZeroWhenTheChildStarts(FleetMachine m)
    {
        _machines.Add(m);
        m.Ok("token-value-1", "ingest", "token");
        m.Ok("other-value-22", "ingest", "other");
        CommandContext.VaultKeyTrackedObserver = key => _tracked.Add((key, key.ToArray()));
        bool? zeroAtStart = null;
        _pty.During = () => zeroAtStart = _tracked.Count == 1 && _tracked[0].Key.All(b => b == 0);
        _pty.Child = argv => $"used {argv[1]}, also other-value-22\n";
        var console = new FakeConsole("") { Interleaved = true };
        string[] command = ["run", "curl", "{{token}}"];

        var exit = CliRunner.Run(m.Context(console, command) with { PtyRunner = () => _pty }, command);

        Assert.True(exit == 0, console.OutText);
        Assert.Equal(1, _pty.Starts);
        Assert.True(zeroAtStart, "the vault key is zero when the child starts");
        var (_, asReceived) = Assert.Single(_tracked);
        Assert.Contains(asReceived, b => b != 0); // it was a key when run got it
        // The fingerprint key outlives it: the substituted value and the vault's other value are still masked.
        Assert.Equal("used [REDACTED: token], also [REDACTED: other]\n", _pty.Output.ToString());
    }

    [Fact]
    public void Run_YubiKeyUnlock_VaultKeyIsZeroWhenTheChildStarts()
    {
        var m = new FleetMachine("run-key-yk", SimulatedYubiKeyService.WithKeys(SerialA));
        InitRecordVault(m);

        AssertKeyZeroWhenTheChildStarts(m);
    }

    [Fact]
    public void Run_TpmUnlock_VaultKeyIsZeroWhenTheChildStarts()
    {
        var m = new FleetMachine("run-key-tpm") { Tpm = RandomNumberGenerator.GetBytes(32) };
        m.Ok("", "init", "--tpm", "--no-password", "--no-recovery");

        AssertKeyZeroWhenTheChildStarts(m);
    }
}
