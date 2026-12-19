using System.Security.Cryptography;
using Xunit;

namespace TswapTests;

/// <summary>
/// Every boxed banner <c>TswapCli</c> prints, byte for byte: the blank line above it (a <c>\n</c> inside the first
/// string, so never <c>\r\n</c>), the three rows, the blank line below (again a bare <c>\n</c>), on stdout only, and
/// the text on either side of it. <see cref="BannerAlignmentTests"/> checks widths; this pins the bytes.
/// </summary>
public sealed class BannerBytesTests : IDisposable
{
    private static readonly string NL = Environment.NewLine;

    private const string Top40 = "╔════════════════════════════════════════╗";
    private const string Bottom40 = "╚════════════════════════════════════════╝";
    private const string Top64 = "╔════════════════════════════════════════════════════════════════╗";
    private const string Bottom64 = "╚════════════════════════════════════════════════════════════════╝";

    private const string SlotRequest = "║  tswap - Slot Request (new machine)    ║";
    private const string SlotRequestCreated = "║  ✓ SLOT REQUEST CREATED                ║";
    private const string InitComplete = "║  ✓ INITIALISATION COMPLETE             ║";
    private const string InitYubiKey = "║  tswap - Keyring Initialisation        ║";
    private const string InitFido2 = "║  tswap - FIDO2 Keyring Initialisation  ║";
    private const string InitTpm = "║  tswap - TPM Keyring Initialisation    ║";
    private const string InitSecureEnclave = "║  tswap - Secure Enclave Keyring Init   ║";
    private const string Migrate = "║  tswap - Security Configuration Migration                      ║";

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

    /// <summary>One expected banner: the stdout text that ends just before it (null: nothing at all), its middle row, and the text that follows it.</summary>
    private sealed record Expected(string? Before, string Side, string After, bool Wide = false);

    /// <summary>
    /// <paramref name="stdout"/> holds exactly these banners, in this order, each as the bytes
    /// <c>\n</c>, top, line end, side, line end, bottom, <c>\n</c>, line end; and <paramref name="stderr"/> holds no box character.
    /// </summary>
    private static void AssertBanners(string stdout, string stderr, params Expected[] banners)
    {
        var at = 0;
        foreach (var banner in banners)
        {
            var box = "\n" + (banner.Wide ? Top64 : Top40) + NL + banner.Side + NL + (banner.Wide ? Bottom64 : Bottom40) + "\n" + NL;
            var top = stdout.IndexOf('╔', at);
            Assert.True(top > 0, $"no further banner for '{banner.Side}' in: {stdout}");
            var start = top - 1;
            Assert.True(string.CompareOrdinal(stdout, start, box, 0, box.Length) == 0 && stdout.Length - start >= box.Length,
                $"the banner '{banner.Side}' is not written byte for byte: {stdout[start..Math.Min(stdout.Length, start + box.Length + 8)]}");
            var before = stdout[at..start];
            if (banner.Before is null)
                Assert.Equal("", before);
            else
                Assert.EndsWith(banner.Before, before, StringComparison.Ordinal);
            at = start + box.Length;
            Assert.StartsWith(banner.After, stdout[at..], StringComparison.Ordinal);
        }
        Assert.Equal(banners.Length, stdout.Count(ch => ch == '╔'));
        Assert.Equal(banners.Length * 2, stdout.Count(ch => ch == '║'));
        Assert.Equal(banners.Length, stdout.Count(ch => ch == '╚'));
        Assert.DoesNotContain(stderr, ch => ch is '╔' or '║' or '╚' or '═' or '╗' or '╝');
    }

    private static (string Out, string Err) Ok((int Exit, string Out, string Err) run)
    {
        Assert.True(run.Exit == 0, run.Err + run.Out);
        return (run.Out, run.Err);
    }

    [Fact]
    public void Migrate_Banner()
    {
        var m = Machine("bytes-migrate");
        m.Tpm = RandomNumberGenerator.GetBytes(32);
        m.Ok("", "init", "--tpm", "--no-password", "--no-recovery");

        var (stdout, stderr) = Ok(m.Run("", "migrate"));

        AssertBanners(stdout, stderr, new Expected(null, Migrate, "'migrate' only applies to YubiKey vaults.", Wide: true));
    }

    [Fact]
    public void GuidedInit_CompleteBanner()
    {
        var m = Machine("bytes-guided", 11, 12);
        m.SecureEnclave = RandomNumberGenerator.GetBytes(32);

        var (stdout, stderr) = Ok(m.RunOnTerminal("\n1 2 3\ny\n\nn\n", "init", "--no-password"));

        AssertBanners(stdout, stderr, new Expected("Will other machines use this vault? (y/N): ", InitComplete, "Slots (each opens the vault on its own):" + NL));
    }

    [Fact]
    public void SlotRequestYubiKey_BothBanners()
    {
        var m = Machine("bytes-request-yubikey", 11111111);

        var (stdout, stderr) = Ok(m.Run("", "slot", "request", m.PathOf("request.json")));

        AssertBanners(stdout, stderr,
            new Expected(null, SlotRequest, "Enrolling one YubiKey for this machine's slot, then generating the slot's" + NL),
            new Expected("Choose [1/2, default 1]: ", SlotRequestCreated, "YubiKey Serial: 11111111" + NL));
    }

    [Fact]
    public void SlotRequestTpm_BothBanners()
    {
        var m = Machine("bytes-request-tpm");
        m.Tpm = RandomNumberGenerator.GetBytes(32);

        var (stdout, stderr) = Ok(m.Run("", "slot", "request", "--tpm", m.PathOf("request.json")));

        AssertBanners(stdout, stderr,
            new Expected(null, SlotRequest, "Enrolling this machine's TPM for its slot, then generating the slot's" + NL),
            new Expected("file this produces to an already-enrolled machine and run 'slot approve' there.\n" + NL, SlotRequestCreated, "Backend: TPM" + NL));
    }

    [Fact]
    public void InitYubiKey_BothBanners()
    {
        var m = Machine("bytes-init-yubikey", 11111111);

        var (stdout, stderr) = Ok(m.Run("", "init", "--yubikey", "--no-password", "--no-recovery"));

        AssertBanners(stdout, stderr,
            new Expected(null, InitYubiKey, "This vault's master key (K_v) is random and wrapped by one YubiKey's slot" + NL),
            new Expected("Choose [1/2, default 1]: ", InitComplete, "YubiKey Serial: 11111111" + NL));
    }

    [Fact]
    public void InitFido2_BothBanners()
    {
        var m = Machine("bytes-init-fido2");
        m.Fido2Keys = new FakeFido2Keys();
        m.Terminal = new FakeTerminal();
        m.Fido2Keys.AddKey(33060005, Fido2TestSlots.Aaguid);
        m.Terminal.Enqueue(FakeFido2Keys.DefaultPin, FakeFido2Keys.DefaultPin);

        var (stdout, stderr) = Ok(m.Run("", "init", "--fido2"));

        AssertBanners(stdout, stderr,
            new Expected(null, InitFido2, "This vault's master key (K_v) is random and wrapped by one security key's FIDO2 slot" + NL),
            new Expected("Enrolling a FIDO2 credential on YubiKey 33060005 (its PIN and a touch, twice)..." + NL, InitComplete, "FIDO2 key:      YubiKey 33060005" + NL));
    }

    [Fact]
    public void InitTpm_BothBanners()
    {
        var m = Machine("bytes-init-tpm");
        m.Tpm = RandomNumberGenerator.GetBytes(32);

        var (stdout, stderr) = Ok(m.Run("", "init", "--tpm", "--no-password", "--no-recovery"));

        AssertBanners(stdout, stderr,
            new Expected(null, InitTpm, "This vault's master key (K_v) is random and wrapped by this machine's TPM" + NL),
            new Expected("Sealing a new key to this machine's TPM..." + NL, InitComplete, "Backend: TPM keyring (k = 1, 1 slot: machine only)" + NL));
    }

    [Fact]
    public void InitSecureEnclave_BothBanners()
    {
        var m = Machine("bytes-init-secure-enclave");
        m.SecureEnclave = RandomNumberGenerator.GetBytes(32);

        var (stdout, stderr) = Ok(m.Run("", "init", "--secure-enclave", "--no-touch", "--no-password", "--no-recovery"));

        AssertBanners(stdout, stderr,
            new Expected(null, InitSecureEnclave, "This vault's master key (K_v) is random and wrapped by this machine's Secure Enclave" + NL),
            new Expected("Creating a Secure Enclave key with no presence requirement (--no-touch)..." + NL, InitComplete, "Backend: Secure Enclave keyring (k = 1, 1 slot: machine only)" + NL));
    }
}
