using System.Security.Cryptography;
using Xunit;
using Xunit.Sdk;

namespace TswapTests;

/// <summary>
/// <see cref="RecordVaultTestSupport.RecoveryKeyFrom"/> on output with no recovery key header. The private copies it
/// replaced in five test classes computed <c>lines[IndexOf(header) + 1]</c>, which is <c>lines[0]</c> when the header
/// is missing: they returned the output's first line as if it were the key. The shared helper fails there instead.
/// </summary>
public sealed class RecoveryKeyFromTests : IDisposable
{
    private const string Header = "Recovery Private Key (base64):";

    private readonly List<FleetMachine> _machines = [];

    public void Dispose()
    {
        foreach (var m in _machines)
            m.Dispose();
    }

    /// <summary>What each replaced copy did, kept here to show the difference.</summary>
    private static string ReplacedCopy(string initOutput)
    {
        var lines = initOutput.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
        return lines[lines.IndexOf(Header) + 1];
    }

    [Fact]
    public void InitWithoutARecoverySlot_PrintsNoHeader_AndTheHelperFails_WhereTheCopiesReturnedTheFirstLine()
    {
        var m = new FleetMachine("no-recovery", SimulatedYubiKeyService.WithKeys());
        _machines.Add(m);
        m.Tpm = RandomNumberGenerator.GetBytes(32);
        var stdout = m.Ok("", "init", "--tpm", "--no-password", "--no-recovery");
        Assert.DoesNotContain(Header, stdout);

        var failure = Assert.Throws<TrueException>(() => RecordVaultTestSupport.RecoveryKeyFrom(stdout));

        Assert.Contains("init printed no recovery key", failure.Message);
        Assert.Equal(stdout.Split('\n')[0].TrimEnd('\r'), ReplacedCopy(stdout));
    }

    [Theory]
    [InlineData("")]
    [InlineData("first line\nsecond line\n")]
    [InlineData("Recovery Private Key (hex):\nAAAA\n")]
    public void NoHeader_Fails(string output)
    {
        Assert.Throws<TrueException>(() => RecordVaultTestSupport.RecoveryKeyFrom(output));
    }

    [Theory]
    [InlineData("Recovery Private Key (base64):\nQUJD\n")]
    [InlineData("Recovery Private Key (base64):\r\nQUJD\r\n")]
    [InlineData("banner\n\nRecovery Private Key (base64):\nQUJD\nmore\n")]
    public void WithTheHeader_TheHelperAndTheReplacedCopyAgree(string output)
    {
        Assert.Equal("QUJD", RecordVaultTestSupport.RecoveryKeyFrom(output));
        Assert.Equal("QUJD", ReplacedCopy(output));
    }

    /// <summary>The other difference: the helper trims both ends of each line, the copies only a trailing CR.</summary>
    [Fact]
    public void AnIndentedHeader_IsFoundByTheHelper_NotByTheReplacedCopy()
    {
        const string output = "first\n  Recovery Private Key (base64):\n  QUJD\n";

        Assert.Equal("QUJD", RecordVaultTestSupport.RecoveryKeyFrom(output));
        Assert.Equal("first", ReplacedCopy(output));
    }
}
