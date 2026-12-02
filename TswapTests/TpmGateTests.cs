using System.Reflection;
using Xunit;

namespace TswapTests;

/// <summary>
/// Issue #471: the TPM tests run only against a simulator, or on this machine's TPM on purpose
/// (<c>TSWAP_TEST_REAL_TPM=1</c>); the ones that fail an authorisation or read the lockout need a simulator always.
/// Plain facts: they run everywhere, in <c>--unit</c>.
/// </summary>
public class TpmGateTests
{
    private const string Unset = "<unset>";

    private static Func<string, string?> Env(string tcti, string realTpm) => name => name switch
    {
        "TPM2TOOLS_TCTI" => tcti == Unset ? null : tcti,
        TpmGate.RealTpmVariable => realTpm == Unset ? null : realTpm,
        _ => null,
    };

    public static TheoryData<string, string, bool, bool, string?> SkipRows()
    {
        TheoryData<string, string, bool, bool, string?> rows = new()
        {
            // TPM2TOOLS_TCTI, TSWAP_TEST_REAL_TPM, simulatorOnly, linux, the skip reason.
            { Unset, Unset, false, true, TpmGate.SkipText },                                   // 1
            { "swtpm:port=2321", Unset, false, true, null },                                   // 2
            { "swtpm", Unset, false, true, null },                                             // 3
            { "mssim:host=localhost,port=2321", Unset, false, true, null },                    // 4
            { "libtpms:/tmp/state", Unset, false, true, null },                                // 5
            { "libtss2-tcti-swtpm.so.0:port=2321", Unset, false, true, null },                 // 6
            { "device:/dev/tpmrm0", Unset, false, true, TpmGate.SkipText },                    // 7
            { Unset, "1", false, true, null },                                                 // 9
            { "device:/dev/tpmrm0", "1", false, true, null },                                  // 10
            { "device:/dev/tpmrm0", "1", true, true, TpmGate.SimulatorOnlyText },              // 12
            { "swtpm:port=2321", "1", true, true, null },                                      // 13
            { "swtpm:port=2321", Unset, false, false, TpmGate.NotLinuxText },                  // 14
        };
        // 8: a real TPM, a TCTI that runs or wraps anything, another spelling, a path, empty.
        foreach (var tcti in new[] { "device", "tabrmd", "cmd:swtpm socket ...", "pcap:swtpm:port=2321", "SWTPM:port=2321", " swtpm",
                     "swtpmx:port=1", "/usr/lib64/libtss2-tcti-swtpm.so.0", "" })
            rows.Add(tcti, Unset, false, true, TpmGate.SkipText);
        // 11: only exactly "1" opts in.
        foreach (var realTpm in new[] { "true", "yes", " 1" })
            rows.Add(Unset, realTpm, false, true, TpmGate.SkipText);
        return rows;
    }

    [Theory]
    [MemberData(nameof(SkipRows))]
    public void SkipReason_RunsOnlyOnASimulatorOrOnPurpose(string tcti, string realTpm, bool simulatorOnly, bool linux, string? expected)
    {
        Assert.Equal(expected, TpmGate.SkipReason(Env(tcti, realTpm), linux, simulatorOnly));
    }

    [Theory]
    [InlineData("swtpm")]
    [InlineData("mssim")]
    [InlineData("libtpms")]
    [InlineData("libtss2-tcti-swtpm.so")]
    [InlineData("libtss2-tcti-swtpm.so.0")]
    [InlineData("libtss2-tcti-mssim.so")]
    [InlineData("libtss2-tcti-mssim.so.0")]
    [InlineData("libtss2-tcti-libtpms.so")]
    [InlineData("libtss2-tcti-libtpms.so.0:x")]
    public void IsSimulator_TheSimulatorNames(string tcti)
    {
        Assert.True(TpmGate.IsSimulator(tcti));
    }

    [Theory]
    [InlineData(Unset, Unset, true, TpmGate.WindowsSkipText)]
    [InlineData(Unset, "1", true, null)]
    [InlineData(Unset, "true", true, TpmGate.WindowsSkipText)]
    [InlineData(Unset, " 1", true, TpmGate.WindowsSkipText)]
    [InlineData(Unset, "0", true, TpmGate.WindowsSkipText)]
    [InlineData(Unset, "1", false, TpmGate.NotWindowsText)]
    [InlineData("swtpm:port=2321", Unset, true, TpmGate.WindowsSkipText)]
    public void WindowsSkipReason_RunsOnlyOnPurpose(string tcti, string realTpm, bool windows, string? expected)
    {
        Assert.Equal(expected, TpmGate.WindowsSkipReason(Env(tcti, realTpm), windows));
    }

    private static readonly string[] SimulatorOnly =
    [
        "AuthValue_IsTheRaw32Bytes", "WrongPassword_OneTpmAttempt_RightMessage", "StrippedHeader_StillNeedsThePassword",
        "StrippedHeader_V020RsaSlot_StillNeedsThePassword", "LockoutProbe_ReadsTheFlag", "Lockout_RightMessage",
    ];

    [Fact]
    public void EveryTpmTest_IsGated()
    {
        var linux = TpmTestMethods("Tpm");
        Assert.True(linux.Count >= 28, $"only {linux.Count} Category=Tpm tests found");
        var ungated = linux.Where(m => !m.IsDefined(typeof(TpmFactAttribute)) && !m.IsDefined(typeof(TpmTheoryAttribute))
                                       && !m.IsDefined(typeof(TpmSimulatorFactAttribute)))
            .Select(Name).ToList();
        Assert.True(ungated.Count == 0, "not gated: " + string.Join(", ", ungated));
        foreach (var name in SimulatorOnly)
        {
            var method = Assert.Single(linux, m => m.Name == name);
            Assert.True(method.IsDefined(typeof(TpmSimulatorFactAttribute)), $"{Name(method)} needs [TpmSimulatorFact]");
        }

        var windows = TpmTestMethods("TpmWindows");
        Assert.True(windows.Count >= 17, $"only {windows.Count} Category=TpmWindows tests found");
        var ungatedWindows = windows.Where(m => !m.IsDefined(typeof(TpmWindowsFactAttribute))).Select(Name).ToList();
        Assert.True(ungatedWindows.Count == 0, "not gated: " + string.Join(", ", ungatedWindows));
    }

    private static string Name(MethodInfo m) => $"{m.DeclaringType!.Name}.{m.Name}";

    // The test methods (any FactAttribute, subclasses included) of the types carrying [Trait("Category", <category>)].
    private static List<MethodInfo> TpmTestMethods(string category) =>
        [.. typeof(TpmGateTests).Assembly.GetTypes()
            .Where(t => CustomAttributeData.GetCustomAttributes(t).Any(a =>
                a.AttributeType == typeof(TraitAttribute)
                && a.ConstructorArguments is [{ Value: "Category" }, { Value: string value }]
                && value == category))
            .SelectMany(t => t.GetMethods(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
            .Where(m => m.GetCustomAttributes<FactAttribute>(inherit: true).Any())];
}
