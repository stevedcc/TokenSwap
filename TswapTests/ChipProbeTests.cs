using System.Security.Cryptography;
using TswapCli;
using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>Guided init, task 1: which chip this machine can offer to <c>init</c>.</summary>
public class ChipProbeTests
{
    [Fact]
    public void FleetMachine_WithASecureEnclave_OffersIt()
    {
        using var m = new FleetMachine("chip") { SecureEnclave = RandomNumberGenerator.GetBytes(32) };
        Assert.Equal(new MachineChip(HardwareBackend.SecureEnclave, null), m.Context(new FakeConsole(""), ["init"]).ChipProbe());
    }

    [Fact]
    public void FleetMachine_WithATpm_OffersIt()
    {
        using var m = new FleetMachine("chip") { Tpm = RandomNumberGenerator.GetBytes(32) };
        Assert.Equal(new MachineChip(HardwareBackend.Tpm, null), m.Context(new FakeConsole(""), ["init"]).ChipProbe());
    }

    [Fact]
    public void FleetMachine_WithNoChip_OffersNone()
    {
        using var m = new FleetMachine("chip");
        Assert.Equal(new MachineChip(null, null), m.Context(new FakeConsole(""), ["init"]).ChipProbe());
    }

    [Fact]
    public void LinuxTpmProbe_ReportsWhyNot()
    {
        Assert.Equal((true, (string?)null), TswapCore.Vault.Interop.LinuxTpmProbeOutcome.From(0, ""));
        // Brief T67 (#461), owner ruling 2026-12-01 (sanctioned assertion change): a TPM that exists but can't be opened says so.
        Assert.Equal((false, (string?)"TPM found, but you can't open /dev/tpmrm0 (permission denied): add yourself to its group (tss on most distributions) with 'sudo usermod -aG tss $USER', then log out and in again"),
            TswapCore.Vault.Interop.LinuxTpmProbeOutcome.From(1,
                "\nERROR:tcti:src/tss2-tcti/tcti-device.c:452:Tss2_Tcti_Device_Init() Failed to open device file /dev/tpmrm0: Permission denied\nERROR: Could not load tcti, got: \"device\"\n"));
        Assert.Equal((false, (string?)"no TPM found or no access to it (tpm2_getcap failed with exit code 2)"),
            TswapCore.Vault.Interop.LinuxTpmProbeOutcome.From(2, "  \n"));
        Assert.Equal((false, (string?)"tpm2-tools is not installed"),
            TswapCore.Vault.Interop.LinuxTpmProbeOutcome.From(new TswapException("tpm2-tools is not installed")));
    }

    // Brief T67 (#461): what tpm2_getcap's stderr says, as recorded (tpm2-tss 4.1.5, tpm2-tools 5.7; #461's own line).
    private const string Denied461 =
        "ERROR:tcti:src/tss2-tcti/tcti-device.c:421:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file /dev/tpmrm0: Permission denied";
    private const string CouldNotLoad = "ERROR: Could not load tcti, got: \"device\"";

    private static string CapturedDeviceLine(string device, string reason) =>
        $"ERROR:tcti:src/tss2-tcti/tcti-device.c:455:Tss2_Tcti_Device_Init() Failed to open specified TCTI device file {device}: {reason} \n";

    private static string CapturedLoaderLines(string device) =>
        "ERROR:tcti:src/tss2-tcti/tctildr-dl.c:149:tcti_from_file() Could not initialize TCTI file: device \n" +
        "ERROR:tcti:src/tss2-tcti/tctildr.c:477:tctildr_init_context_data() Failed to instantiate TCTI \n" +
        $"ERROR: Could not load tcti, got: \"device:{device}\"\n";

    private static string Captured(string device, string reason) => CapturedDeviceLine(device, reason) + CapturedLoaderLines(device);

    private const string DeniedText =
        "TPM found, but you can't open /dev/tpmrm0 (permission denied): add yourself to its group (tss on most distributions) with 'sudo usermod -aG tss $USER', then log out and in again";
    private const string MissingText = "no TPM found (no TPM device under /dev)";
    private static string Today(string firstLine) => $"no TPM found or no access to it (tpm2_getcap failed: {firstLine})";

    public static TheoryData<string, string, string, string?> ProbeRows()
    {
        const string denied = "Permission denied", missing = "No such file or directory";
        var row3 = CapturedDeviceLine("/dev/tpmrm0", denied) + CapturedDeviceLine("/dev/tpm0", missing) + CapturedLoaderLines("/dev/tpm0");
        var row10 = CapturedDeviceLine("/dev/tpm0", missing) + CapturedDeviceLine("/dev/tpmrm0", denied) + CapturedLoaderLines("/dev/tpm0");
        const string warning =
            "WARNING:tcti:src/tss2-tcti/tcti-device.c:440:Tss2_Tcti_Device_Init() Failed to open default TCTI device file /dev/tpmrm0: Permission denied";
        var german = Denied461.Replace(denied, "Keine Berechtigung");
        var busy = Denied461.Replace(denied, "Device or resource busy");
        var retrying = Denied461 + " (retrying)";
        var older = Denied461.Replace("Failed to open specified TCTI device file", "Failed to open TCTI device file");
        return new()
        {
            // #, stderr, the reason, the detail.
            { "1", Denied461 + "\n" + CouldNotLoad + "\n", DeniedText, Denied461 },
            { "2", Captured("/dev/tpmrm0", missing) + Captured("/dev/tpm0", missing), MissingText, CapturedDeviceLine("/dev/tpmrm0", missing).Trim() },
            { "3", row3, DeniedText, CapturedDeviceLine("/dev/tpmrm0", denied).Trim() },
            { "4", CapturedDeviceLine("/dev/tpmrm0", missing) + CapturedDeviceLine("/dev/tpm0", denied),
                Today(CapturedDeviceLine("/dev/tpmrm0", missing).Trim()), null },
            { "5", warning, DeniedText, warning },
            { "6", german + "\n" + CouldNotLoad + "\n", Today(german), null },
            { "7", busy + "\n" + CouldNotLoad + "\n", Today(busy), null },
            { "8", retrying + "\n" + CouldNotLoad + "\n", Today(retrying), null },
            { "9", CouldNotLoad, Today(CouldNotLoad), null },
            { "10", row10, DeniedText, CapturedDeviceLine("/dev/tpmrm0", denied).Trim() },
            { "11", older, DeniedText, older },
        };
    }

    [LinuxTheory("Tpm2ToolsInterop.Probe is Linux only")]
    [MemberData(nameof(ProbeRows))]
    public void LinuxTpmProbe_ThroughTheProbe(string row, string stderr, string reason, string? detail)
    {
        // [LinuxTheory] skips it elsewhere; this throw (not a return) keeps a broken gate from passing vacuously.
        if (!OperatingSystem.IsLinux())
            throw new Xunit.Sdk.XunitException("Tpm2ToolsInterop.Probe runs on Linux only");
        List<string> commands = [];
        using var _ = TswapCore.Vault.Interop.Tpm2ToolsInterop.UseRunner((command, _, _, _) =>
        {
            commands.Add(command);
            return new TswapCore.Vault.Interop.TpmToolRun(1, [], stderr);
        });

        var probe = TswapCore.Vault.Interop.Tpm2ToolsInterop.Probe();

        Assert.Equal(["tpm2_getcap"], commands);
        Assert.False(probe.Available, row);
        Assert.Equal(reason, probe.Reason);
        Assert.Equal(detail, probe.Detail);
    }

    [Fact]
    public void WindowsTpmProbe_ReportsWhyNot()
    {
        const string NoProvider = "the Microsoft Platform Crypto Provider isn't available (no TPM, or it is disabled)";
        Assert.Equal((true, (string?)null), TswapCore.Vault.Interop.PlatformCryptoProviderInterop.ProbeOutcome(true, null));
        Assert.Equal((false, (string?)NoProvider), TswapCore.Vault.Interop.PlatformCryptoProviderInterop.ProbeOutcome(false, null));
        Assert.Equal((false, (string?)"The TPM is disabled in the firmware."),
            TswapCore.Vault.Interop.PlatformCryptoProviderInterop.ProbeOutcome(false,
                new System.Security.Cryptography.CryptographicException("The TPM is disabled in the firmware.")));
        Assert.Equal((false, (string?)NoProvider),
            TswapCore.Vault.Interop.PlatformCryptoProviderInterop.ProbeOutcome(false, new System.Security.Cryptography.CryptographicException("  ")));
    }

    [Fact]
    public void SecureEnclaveProbe_HasAFallbackReason()
    {
        Assert.Equal(new MachineChip(HardwareBackend.SecureEnclave, null), ChipProbe.FromSecureEnclaveProbe(true));
        Assert.Equal(new MachineChip(null, "the Secure Enclave isn't available on this Mac (Intel Macs without a T2 chip have none)"),
            ChipProbe.FromSecureEnclaveProbe(false));
    }

    [Fact]
    public void ChipProbe_CarriesTheProbesReason()
    {
        Assert.Equal(new MachineChip(HardwareBackend.Tpm, null), ChipProbe.FromProbe(HardwareBackend.Tpm, (true, null)));
        Assert.Equal(new MachineChip(null, "no access"), ChipProbe.FromProbe(HardwareBackend.Tpm, (false, "no access")));
    }

    [LinuxFact]
    public void Detect_OnLinux_NeverOffersASecureEnclave()
    {
        Assert.NotEqual(HardwareBackend.SecureEnclave, ChipProbe.Detect().Backend);
    }
}
