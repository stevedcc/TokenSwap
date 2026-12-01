using Xunit;

namespace TswapTests;

/// <summary>Issue #471: whether the Linux TPM tests may run, and on what.</summary>
internal static class TpmGate
{
    public const string RealTpmVariable = "TSWAP_TEST_REAL_TPM";
    public const string SkipText = "Uses a TPM: set TPM2TOOLS_TCTI to a simulator (swtpm:..., mssim:... or libtpms:...; " +
        "./runtests.sh --tpm sets swtpm) or TSWAP_TEST_REAL_TPM=1 to use this machine's TPM (the tests that fail an " +
        "authorisation or read the lockout still need a simulator).";
    public const string SimulatorOnlyText = "Needs a TPM simulator (TPM2TOOLS_TCTI=swtpm:..., mssim:... or libtpms:...): " +
        "it drives the TPM's dictionary-attack counter or reads its lockout auth.";
    public const string NotLinuxText = "Linux TPM tests run on Linux only.";
    public const string NotWindowsText = "Windows TPM tests run on Windows only.";
    public const string WindowsSkipText = "Uses this machine's TPM (Windows has no TPM simulator tswap can use): set " +
        "TSWAP_TEST_REAL_TPM=1 (./runtests.sh --tpm-windows does) to run it; its wrong-password test counts against " +
        "Windows' TPM lockout.";

    // Tss2_TctiLdr_Initialize reads name[:config]; a short name becomes libtss2-tcti-<name>.so.0, and a name may also be a
    // library file name. Only these names are simulators, compared ordinally (library names are case-sensitive file
    // names on Linux); device, tabrmd (a real TPM), cmd (runs any command), pcap (wraps another TCTI), a path, another
    // letter case, white space and an empty value are not.
    private static readonly HashSet<string> SimulatorNames = new(StringComparer.Ordinal)
    {
        "swtpm", "mssim", "libtpms",
        "libtss2-tcti-swtpm.so", "libtss2-tcti-swtpm.so.0",
        "libtss2-tcti-mssim.so", "libtss2-tcti-mssim.so.0",
        "libtss2-tcti-libtpms.so", "libtss2-tcti-libtpms.so.0",
    };

    /// <summary>Whether <paramref name="tcti"/> (a <c>TPM2TOOLS_TCTI</c> value) names a TPM simulator: its name, the text before the first <c>:</c>, is one of the simulator names exactly.</summary>
    internal static bool IsSimulator(string? tcti)
    {
        if (tcti is null)
            return false;
        var colon = tcti.IndexOf(':');
        return SimulatorNames.Contains(colon < 0 ? tcti : tcti[..colon]);
    }

    /// <summary>
    /// Why a Linux TPM test is skipped, or null to run it: off Linux, <see cref="NotLinuxText"/>; on a simulator, run;
    /// otherwise, unless <paramref name="simulatorOnly"/>, run when <see cref="RealTpmVariable"/> is exactly <c>1</c>.
    /// </summary>
    internal static string? SkipReason(Func<string, string?> env, bool linux, bool simulatorOnly)
    {
        if (!linux)
            return NotLinuxText;
        if (IsSimulator(env("TPM2TOOLS_TCTI")))
            return null;
        if (!simulatorOnly && env(RealTpmVariable) == "1")
            return null;
        return simulatorOnly ? SimulatorOnlyText : SkipText;
    }

    /// <summary>Why a Windows TPM test is skipped, or null to run it: only on Windows with <see cref="RealTpmVariable"/> exactly <c>1</c>.</summary>
    internal static string? WindowsSkipReason(Func<string, string?> env, bool windows)
    {
        if (!windows)
            return NotWindowsText;
        return env(RealTpmVariable) == "1" ? null : WindowsSkipText;
    }
}

/// <summary>Issue #471: a Linux TPM test, run only on a simulator or with <c>TSWAP_TEST_REAL_TPM=1</c>.</summary>
public sealed class TpmFactAttribute : FactAttribute
{
    public TpmFactAttribute() => Skip = TpmGate.SkipReason(Environment.GetEnvironmentVariable, OperatingSystem.IsLinux(), simulatorOnly: false);
}

/// <summary>Issue #471: <see cref="TpmFactAttribute"/>'s rule for a theory.</summary>
public sealed class TpmTheoryAttribute : TheoryAttribute
{
    public TpmTheoryAttribute() => Skip = TpmGate.SkipReason(Environment.GetEnvironmentVariable, OperatingSystem.IsLinux(), simulatorOnly: false);
}

/// <summary>Issue #471: a Linux TPM test that fails an authorisation or reads the lockout: on a simulator only.</summary>
public sealed class TpmSimulatorFactAttribute : FactAttribute
{
    public TpmSimulatorFactAttribute() => Skip = TpmGate.SkipReason(Environment.GetEnvironmentVariable, OperatingSystem.IsLinux(), simulatorOnly: true);
}

/// <summary>Issue #471: a Windows TPM test, run only with <c>TSWAP_TEST_REAL_TPM=1</c> (Windows has no simulator tswap can use).</summary>
public sealed class TpmWindowsFactAttribute : FactAttribute
{
    public TpmWindowsFactAttribute() => Skip = TpmGate.WindowsSkipReason(Environment.GetEnvironmentVariable, OperatingSystem.IsWindows());
}
