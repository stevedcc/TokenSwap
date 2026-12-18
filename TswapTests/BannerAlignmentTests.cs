using System.Security.Cryptography;
using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T34 (#337.6): <c>init</c>'s banners line up and are in British spelling; and the one helper that writes every
/// banner in <c>TswapCli</c> makes its rows as wide as its box.
/// </summary>
public sealed class BannerAlignmentTests : IDisposable
{
    private readonly List<FleetMachine> _machines = [];

    public void Dispose()
    {
        foreach (var m in _machines)
            m.Dispose();
    }

    private FleetMachine Machine(string name, params int[] serials)
    {
        var m = new FleetMachine(name, SimulatedYubiKeyService.WithKeys(serials));
        _machines.Add(m);
        return m;
    }

    private static void AssertInitBanners(string stdout)
    {
        BannerAssert.LinesUp(stdout);
        Assert.Contains("INITIALISATION COMPLETE", stdout);
        Assert.DoesNotContain("Initialization", stdout);
        Assert.DoesNotContain("INITIALIZATION", stdout);
    }

    [Fact]
    public void InitTpm_BannersLineUp()
    {
        var m = Machine("banner-tpm");
        m.Tpm = RandomNumberGenerator.GetBytes(32);

        AssertInitBanners(m.Ok("", "init", "--tpm", "--no-password", "--no-recovery"));
    }

    [Fact]
    public void InitYubiKey_BannersLineUp()
    {
        var m = Machine("banner-yubikey", 11111111);

        AssertInitBanners(m.Ok("", "init", "--yubikey", "--no-password", "--no-recovery"));
    }

    [Fact]
    public void InitFido2_BannersLineUp()
    {
        var m = Machine("banner-fido2");
        m.Fido2Keys = new FakeFido2Keys();
        m.Terminal = new FakeTerminal();
        m.Fido2Keys.AddKey(33060005, Fido2TestSlots.Aaguid);
        m.Terminal.Enqueue(FakeFido2Keys.DefaultPin, FakeFido2Keys.DefaultPin);

        AssertInitBanners(m.Ok("", "init", "--fido2"));
    }

    /// <summary>
    /// Every banner comes from <see cref="TswapCli.Banner.Write"/>, so its rows are as wide as its box by construction;
    /// this pins that for both widths in use (40, and <c>migrate</c>'s 64). <see cref="BannerBytesTests"/> pins each
    /// banner's bytes where a command prints it. (Until the helper, this was a scan of the banner literals in
    /// <c>TswapCli</c>'s source.)
    /// </summary>
    [Theory]
    [InlineData("✓ INITIALISATION COMPLETE", 40)]
    [InlineData("", 40)]
    [InlineData("tswap - Security Configuration Migration", 64)]
    public void TheBannerHelper_WritesRowsAsWideAsItsBox(string title, int width)
    {
        var output = new StringWriter { NewLine = "\n" };

        TswapCli.Banner.Write(output, title, width);

        var rows = output.ToString().Split('\n');
        Assert.Equal(["", "╔" + new string('═', width) + "╗", "║  " + title.PadRight(width - 2) + "║", "╚" + new string('═', width) + "╝", "", ""], rows);
        Assert.All(rows[1..4], row => Assert.Equal(width + 2, row.Length));
    }
}
