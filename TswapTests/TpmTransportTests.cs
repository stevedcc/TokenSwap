using System.Runtime.Versioning;
using TswapCli;
using TswapCore;
using TswapCore.Vault;
using TswapCore.Vault.Interop;
using Xunit;

namespace TswapTests;

/// <summary>
/// Which transport a tpm2-tools child gets (<see cref="TpmTransport"/>): with <c>TPM2TOOLS_TCTI</c> unset, a device
/// node named explicitly, so tpm2-tss's default list never reaches its socket simulators; with it set, the value as it
/// is, and a warning unless it names the device or tabrmd transport. No test here needs a TPM or starts tpm2-tools.
/// </summary>
public class TpmTransportTests
{
    private const string Warning =
        "Warning: TPM2TOOLS_TCTI names a simulator or another transport that is not a TPM device, so keys sealed through it are not protected by this machine's TPM. Unset it to use this machine's TPM.";

    [Theory]
    // TPM2TOOLS_TCTI, /dev/tpmrm0 exists, /dev/tpm0 exists; the transport, whether to warn.
    [InlineData(null, true, true, "device:/dev/tpmrm0", false)]
    [InlineData(null, true, false, "device:/dev/tpmrm0", false)]
    [InlineData(null, false, true, "device:/dev/tpm0", false)]
    [InlineData(null, false, false, "device:/dev/tpmrm0", false)]
    [InlineData("", true, true, "device:/dev/tpmrm0", false)]
    [InlineData("", false, true, "device:/dev/tpm0", false)]
    [InlineData("", false, false, "device:/dev/tpmrm0", false)]
    [InlineData("device", false, false, "device", false)]
    [InlineData("device:/dev/tpm0", true, true, "device:/dev/tpm0", false)]
    [InlineData("device:/dev/tpmrm1", false, false, "device:/dev/tpmrm1", false)]
    [InlineData("tabrmd", true, true, "tabrmd", false)]
    [InlineData("tabrmd:bus_name=com.intel.tss2.Tabrmd", false, false, "tabrmd:bus_name=com.intel.tss2.Tabrmd", false)]
    [InlineData("libtss2-tcti-device.so.0:/dev/tpmrm0", false, false, "libtss2-tcti-device.so.0:/dev/tpmrm0", false)]
    [InlineData("libtss2-tcti-device.so", false, false, "libtss2-tcti-device.so", false)]
    [InlineData("libtss2-tcti-tabrmd.so.0", false, false, "libtss2-tcti-tabrmd.so.0", false)]
    [InlineData("libtss2-tcti-tabrmd.so", false, false, "libtss2-tcti-tabrmd.so", false)]
    [InlineData("swtpm:host=127.0.0.1,port=2321", true, true, "swtpm:host=127.0.0.1,port=2321", true)]
    [InlineData("swtpm", false, false, "swtpm", true)]
    [InlineData("mssim:host=localhost,port=2321", true, true, "mssim:host=localhost,port=2321", true)]
    [InlineData("libtpms", true, true, "libtpms", true)]
    [InlineData("cmd:swtpm socket --tpm2", true, true, "cmd:swtpm socket --tpm2", true)]
    [InlineData("pcap:device:/dev/tpmrm0", true, true, "pcap:device:/dev/tpmrm0", true)]
    [InlineData("libtss2-tcti-swtpm.so.0:port=2321", true, true, "libtss2-tcti-swtpm.so.0:port=2321", true)]
    [InlineData("/usr/lib64/libtss2-tcti-device.so.0", true, true, "/usr/lib64/libtss2-tcti-device.so.0", false)]
    [InlineData("/usr/lib64/libtss2-tcti-device.so.0:/dev/tpm1", true, true, "/usr/lib64/libtss2-tcti-device.so.0:/dev/tpm1", false)]
    [InlineData("libtss2-tcti-device.so.0.0.0", true, true, "libtss2-tcti-device.so.0.0.0", false)]
    [InlineData("libtss2-tcti-tabrmd.so.1", true, true, "libtss2-tcti-tabrmd.so.1", false)]
    [InlineData("/opt/x/libtss2-tcti-swtpm.so.0", true, true, "/opt/x/libtss2-tcti-swtpm.so.0", true)]
    [InlineData("/tmp/device", true, true, "/tmp/device", true)]
    [InlineData("libtss2-tcti-device.sox", true, true, "libtss2-tcti-device.sox", true)]
    [InlineData("libtss2-tcti-device.so.", true, true, "libtss2-tcti-device.so.", true)]
    [InlineData("libtss2-tcti-device", true, true, "libtss2-tcti-device", true)]
    [InlineData("DEVICE:/dev/tpmrm0", true, true, "DEVICE:/dev/tpmrm0", true)]
    [InlineData(" device", true, true, " device", true)]
    [InlineData(" ", true, true, " ", true)]
    [InlineData("none", true, true, "none", true)]
    [InlineData(":/dev/tpmrm0", true, true, ":/dev/tpmrm0", true)]
    public void Decide_NamesADeviceWhenUnset_AndWarnsForAnyOtherTransport(
        string? value, bool resourceManagerExists, bool directExists, string transport, bool warn) =>
        Assert.Equal((transport, warn), TpmTransport.Decide(value, resourceManagerExists, directExists));

    [Fact]
    public void WarningText_IsPinned() => Assert.Equal(Warning, TpmTransport.NotThisMachinesTpmWarning);

    [Theory]
    [InlineData(true, true, "device:/dev/tpmrm0")]
    [InlineData(false, true, "device:/dev/tpm0")]
    [InlineData(false, false, "device:/dev/tpmrm0")]
    public void Apply_Unset_SetsTheDeviceThatExists(bool resourceManagerExists, bool directExists, string expected)
    {
        foreach (var unset in new string?[] { null, "" })
        {
            var environment = new Dictionary<string, string?> { ["PATH"] = "/usr/bin" };
            if (unset is not null)
                environment["TPM2TOOLS_TCTI"] = unset;

            TpmTransport.Apply(environment, path => path == "/dev/tpmrm0" ? resourceManagerExists : path == "/dev/tpm0" && directExists);

            Assert.Equal(expected, environment["TPM2TOOLS_TCTI"]);
            Assert.Equal("/usr/bin", environment["PATH"]);
        }
    }

    [Theory]
    [InlineData("swtpm:host=127.0.0.1,port=2321")]
    [InlineData("device:/dev/tpm0")]
    [InlineData("tabrmd")]
    public void Apply_Set_KeepsTheValue_AndLooksAtNoDevice(string value)
    {
        var environment = new Dictionary<string, string?> { ["TPM2TOOLS_TCTI"] = value };

        TpmTransport.Apply(environment, _ => throw new InvalidOperationException("a set TPM2TOOLS_TCTI needs no device check"));

        Assert.Equal(value, environment["TPM2TOOLS_TCTI"]);
    }

    // The two StartInfo tests set TPM2TOOLS_TCTI for this process for a moment and restore it, as
    // Tpm2ArgvTests.StartInfo_DropsTss2Logging does with TSS2_LOG. No child is started: only the start info is built.
    [SupportedOSPlatform("linux")]
    private static string? StartInfoTcti(string? value, Func<string, bool>? deviceExists)
    {
        var saved = Environment.GetEnvironmentVariable("TPM2TOOLS_TCTI");
        try
        {
            Environment.SetEnvironmentVariable("TPM2TOOLS_TCTI", value);
            var psi = Tpm2ToolsInterop.StartInfo("tpm2_getcap", ["properties-fixed"], redirectStdin: false, deviceExists);
            return psi.Environment.TryGetValue("TPM2TOOLS_TCTI", out var tcti) ? tcti : null;
        }
        finally
        {
            Environment.SetEnvironmentVariable("TPM2TOOLS_TCTI", saved);
        }
    }

    [LinuxFact]
    public void StartInfo_WithoutTcti_NamesADeviceExplicitly()
    {
#pragma warning disable CA1416 // LinuxFact
        Assert.Equal("device:/dev/tpmrm0", StartInfoTcti(null, path => path == "/dev/tpmrm0"));
        Assert.Equal("device:/dev/tpm0", StartInfoTcti(null, path => path == "/dev/tpm0"));
        Assert.Equal("device:/dev/tpmrm0", StartInfoTcti(null, _ => false));
        Assert.Equal("device:/dev/tpmrm0", StartInfoTcti("", _ => false));
        // With the real check: one of the two device nodes, whatever this machine has, never tpm2-tss's default list.
        Assert.Contains(StartInfoTcti(null, null), new[] { "device:/dev/tpmrm0", "device:/dev/tpm0" });
#pragma warning restore CA1416
    }

    [LinuxFact]
    public void StartInfo_WithTcti_PassesItOnUnchanged()
    {
#pragma warning disable CA1416 // LinuxFact
        Assert.Equal("swtpm:host=127.0.0.1,port=2321", StartInfoTcti("swtpm:host=127.0.0.1,port=2321", null));
        Assert.Equal("device:/dev/tpm0", StartInfoTcti("device:/dev/tpm0", _ => false));
        Assert.Equal("tabrmd", StartInfoTcti("tabrmd", _ => false));
#pragma warning restore CA1416
    }

    // tpm2_getcap "fails" at once, so Enrol and Unlock stop at "No usable TPM detected" without a TPM or tpm2-tools.
    private static TpmToolRun NoTpm(string command, IReadOnlyList<string> args, byte[]? stdin, Action? started) =>
        new(1, [], "no TPM in this test");

    private static Config ConfigWithTpmBlob() =>
        new([], "", TestTime.Fixed, Backend: HardwareBackend.Tpm, TpmSealedKey: Convert.ToBase64String(new byte[64]));

    [LinuxTheory]
    [InlineData("swtpm:host=127.0.0.1,port=2321", 1)]
    [InlineData("mssim", 1)]
    [InlineData("device:/dev/tpmrm0", 0)]
    [InlineData("tabrmd", 0)]
    [InlineData("", 0)]
    [InlineData(null, 0)]
    public void Enrol_WarnsEachTime_OnlyForATransportThatIsNotADevice(string? tcti, int perEnrolment)
    {
#pragma warning disable CA1416 // LinuxTheory
        using var _ = Tpm2ToolsInterop.UseRunner(NoTpm);
        var warnings = new StringWriter();
        var service = new LinuxTpmHardwareService(warnings, () => tcti);

        Assert.Throws<TswapException>(() => service.Enrol(null));
        Assert.Throws<TswapException>(() => service.Enrol(null));

        Assert.Equal(string.Concat(Enumerable.Repeat(Warning + Environment.NewLine, 2 * perEnrolment)), warnings.ToString());
#pragma warning restore CA1416
    }

    [LinuxFact]
    public void Unlock_WarnsOncePerService_HoweverOftenItUnlocks()
    {
#pragma warning disable CA1416 // LinuxFact
        using var _ = Tpm2ToolsInterop.UseRunner(NoTpm);
        var warnings = new StringWriter();
        var service = new LinuxTpmHardwareService(warnings, () => "swtpm:host=127.0.0.1,port=2321");
        var config = ConfigWithTpmBlob();

        for (var i = 0; i < 3; i++)
            Assert.Throws<TswapException>(() => service.Unlock(config, _ => 0, password: null));

        Assert.Equal(Warning + Environment.NewLine, warnings.ToString());
#pragma warning restore CA1416
    }

    [LinuxFact]
    public void Unlock_OnADevice_AndWithoutAWriter_SaysNothing()
    {
#pragma warning disable CA1416 // LinuxFact
        using var _ = Tpm2ToolsInterop.UseRunner(NoTpm);
        var warnings = new StringWriter();
        var config = ConfigWithTpmBlob();

        Assert.Throws<TswapException>(() => new LinuxTpmHardwareService(warnings, () => null).Unlock(config, _ => 0, password: null));
        Assert.Throws<TswapException>(() => new LinuxTpmHardwareService(null, () => "swtpm").Unlock(config, _ => 0, password: null));

        Assert.Equal("", warnings.ToString());
        Assert.False(new LinuxTpmHardwareService(warnings, () => "swtpm").IsSimulated); // unchanged: not a test double
#pragma warning restore CA1416
    }

    /// <summary>The composition root hands the real Linux TPM service the writer its warning goes to (the CLI passes stderr).</summary>
    [LinuxFact]
    public void HardwareServices_GiveTheLinuxTpmServiceTheWarningWriter()
    {
#pragma warning disable CA1416 // LinuxFact
        var warnings = new StringWriter();
        var scope = SecureEnclaveOwnerScopeTests.NoSwitchScope();

        var enrolment = Assert.IsType<LinuxTpmHardwareService>(
            HardwareServices.Enrolment(HardwareBackend.Tpm, testKey: null, scope, tpmWarnings: warnings));
        Assert.Same(warnings, enrolment.Warnings);

        var unlock = Assert.IsType<LinuxTpmHardwareService>(
            Assert.Single(HardwareServices.UnlockBackendsWarningTo(testKey: null, scope, warnings), b => b.Backend == HardwareBackend.Tpm));
        Assert.Same(warnings, unlock.Warnings);

        // In test mode the TPM is the simulated one, which has no transport to warn about.
        Assert.IsType<SimulatedHardwareService>(
            HardwareServices.Enrolment(HardwareBackend.Tpm, new byte[32], scope, tpmWarnings: warnings));
#pragma warning restore CA1416
    }

    /// <summary>The device check is <c>File.Exists</c>: it must say yes for a character device, which a TPM node is.</summary>
    [UnixFact]
    public void FileExists_IsTrueForACharacterDevice()
    {
        Assert.True(File.Exists("/dev/null"));
    }
}
