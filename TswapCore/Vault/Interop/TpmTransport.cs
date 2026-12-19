namespace TswapCore.Vault.Interop;

/// <summary>
/// Which TPM transport (TCTI) a tpm2-tools child gets on Linux, as a pure decision (no tool, no platform), so it is
/// tested on every OS.
/// </summary>
/// <remarks>
/// <para><b>Unset.</b> Without <c>TPM2TOOLS_TCTI</c> (or with an empty one, which tpm2-tools reads the same way)
/// tpm2-tools calls <c>Tss2_TctiLdr_Initialize(NULL)</c>, and tpm2-tss walks its default list
/// (<c>src/tss2-tcti/tctildr-dl.c</c>, read in 2.4.6, 3.2.3 and 4.1.3): <c>libtss2-tcti-default.so</c>, tabrmd,
/// <c>device:/dev/tpmrm0</c>, <c>device:/dev/tpm0</c> (4.1 adds <c>/dev/tcm0</c>), then, since 3.0, the <b>swtpm</b>
/// socket transport and <b>mssim</b>, both with their default <c>localhost:2321</c>. So on a machine with no usable
/// TPM device, whatever listens on that port would be taken for the TPM, and a key sealed to it is protected by that
/// program, not by a chip. tswap therefore always names a device: <c>/dev/tpmrm0</c> (the kernel's resource manager)
/// when it exists, else <c>/dev/tpm0</c> when that exists, else <c>/dev/tpmrm0</c> again, so the failure is tpm2-tss's
/// <c>Failed to open specified TCTI device file /dev/tpmrm0: No such file or directory</c>, the text
/// <see cref="LinuxTpmProbeOutcome"/> reads as "no TPM found".</para>
/// <para><b>Set.</b> The value is passed on as it is: the TPM tests and developers point tswap at a simulator this way,
/// and a machine that reaches its TPM through tpm2-abrmd sets <c>tabrmd</c>. Any name but <c>device</c> and
/// <c>tabrmd</c> (the short name, or the library's file name with or without its folder and version numbers; the name
/// is the text before the first <c>:</c>) is not this machine's TPM as far as tswap can tell (swtpm, mssim, libtpms, cmd, pcap, a path, anything
/// else), so the caller prints <see cref="NotThisMachinesTpmWarning"/>.</para>
/// </remarks>
internal static class TpmTransport
{
    /// <summary>The variable tpm2-tools reads its transport from.</summary>
    internal const string Variable = "TPM2TOOLS_TCTI";

    internal const string ResourceManagerDevice = "/dev/tpmrm0";

    internal const string DirectDevice = "/dev/tpm0";

    internal const string NotThisMachinesTpmWarning =
        "Warning: TPM2TOOLS_TCTI names a simulator or another transport that is not a TPM device, so keys sealed through it are not protected by this machine's TPM. Unset it to use this machine's TPM.";

    /// <summary>
    /// The transport to hand a tpm2-tools child, and whether to warn that it is not this machine's TPM:
    /// <paramref name="environmentValue"/> itself when it is set, else an explicit device (see the remarks).
    /// </summary>
    internal static (string Tcti, bool Warn) Decide(string? environmentValue, bool resourceManagerExists, bool directExists)
    {
        if (string.IsNullOrEmpty(environmentValue))
            return ("device:" + (resourceManagerExists || !directExists ? ResourceManagerDevice : DirectDevice), false);
        var colon = environmentValue.IndexOf(':');
        return (environmentValue, !NamesDeviceOrBroker(colon < 0 ? environmentValue : environmentValue[..colon]));
    }

    /// <summary>
    /// Whether a transport name is the device or tabrmd one: the short name, or the library's file name with or without
    /// a folder in front and version numbers behind (<c>/usr/lib64/libtss2-tcti-device.so.0.0.0</c>).
    /// </summary>
    private static bool NamesDeviceOrBroker(string name)
    {
        var file = name[(name.LastIndexOf('/') + 1)..];
        if (file.Length != name.Length || file.StartsWith("libtss2-tcti-", StringComparison.Ordinal))
        {
            // A library: libtss2-tcti-<name>.so[.<digits>]...
            if (!file.StartsWith("libtss2-tcti-", StringComparison.Ordinal))
                return false;
            file = file["libtss2-tcti-".Length..];
            var so = file.IndexOf(".so", StringComparison.Ordinal);
            if (so < 0)
                return false;
            var version = file[(so + 3)..];
            if (version.Length > 0 && (version[0] != '.' || version.EndsWith('.') || version.Contains("..", StringComparison.Ordinal)
                || version.Any(c => c != '.' && !char.IsAsciiDigit(c))))
                return false;
            file = file[..so];
        }
        return DeviceNames.Contains(file);
    }

    // Tss2_TctiLdr_Initialize reads name[:config]; a short name becomes libtss2-tcti-<name>.so.0 (then .so), and a name
    // may be that file name itself. Compared ordinally: library names are case-sensitive file names on Linux. An empty
    // name (":config") is not here: tpm2-tss then walks its default list, sockets included.
    private static readonly HashSet<string> DeviceNames = new(StringComparer.Ordinal) { "device", "tabrmd" };

    /// <summary>Whether <paramref name="environmentValue"/> names a transport to warn about (<see cref="Decide"/>'s second answer).</summary>
    internal static bool NamesAnotherTransport(string? environmentValue) => Decide(environmentValue, false, false).Warn;

    /// <summary>
    /// Sets <see cref="Variable"/> in a child's <paramref name="environment"/> to <see cref="Decide"/>'s transport.
    /// <paramref name="exists"/> (is there such a device node) is asked only when the variable is unset or empty.
    /// </summary>
    internal static void Apply(IDictionary<string, string?> environment, Func<string, bool> exists)
    {
        if (environment.TryGetValue(Variable, out var value) && !string.IsNullOrEmpty(value))
            return;
        environment[Variable] = Decide(null, exists(ResourceManagerDevice), exists(DirectDevice)).Tcti;
    }
}
