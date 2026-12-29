using System.Text;
using TswapCli;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T71 (#463): without libicu, tswap stops at start with its own message instead of the .NET runtime's abort. The
/// rule (<see cref="IcuStartupCheck.ShouldRefuse"/>), the runtime's own ICU probe and the message.
/// </summary>
public class IcuStartupCheckTests
{
    private const string Invariant = "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT";
    private const string AppLocal = "DOTNET_SYSTEM_GLOBALIZATION_APPLOCALICU";

    /// <summary>
    /// One row: the platform, the two variables (null: unset), what loading ICU returns, the expected answer and whether
    /// loading ICU may be tried at all.
    /// </summary>
    [Theory]
    // Not Linux: never refused, ICU never probed.
    [InlineData(false, null, null, false, false, false)]
    // Invariant mode switched on exactly as "1" or "true": the check is skipped.
    [InlineData(true, "1", null, false, false, false)]
    [InlineData(true, "true", null, false, false, false)]
    // Any other value runs the check (the runtime would abort, or tswap fails closed for another casing).
    [InlineData(true, "0", null, false, true, true)]
    [InlineData(true, "false", null, false, true, true)]
    [InlineData(true, "TRUE", null, false, true, true)]
    [InlineData(true, "", null, false, true, true)]
    // An app-local ICU the check can't see: skipped when the variable is non-empty, checked when it is empty.
    [InlineData(true, null, "72.1.0.3", false, false, false)]
    [InlineData(true, null, "", false, true, true)]
    // Linux, neither set: the answer is the probe's.
    [InlineData(true, null, null, true, false, true)]
    [InlineData(true, null, null, false, true, true)]
    public void ShouldRefuse(bool isLinux, string? invariant, string? appLocal, bool icuLoads, bool expected, bool probes)
    {
        var calls = 0;
        string? Env(string name) => name switch
        {
            Invariant => invariant,
            AppLocal => appLocal,
            _ => null,
        };

        var refuse = IcuStartupCheck.ShouldRefuse(isLinux, Env, () =>
        {
            calls++;
            return icuLoads;
        });

        Assert.Equal(expected, refuse);
        Assert.Equal(probes ? 1 : 0, calls);
    }

    [LinuxFact("the check runs on Linux only")]
    public void LoadIcu_FindsTheTestHostsIcu() =>
        // The test host has ICU. This also pins the runtime's entry point: a renamed one throws
        // EntryPointNotFoundException here.
        Assert.True(IcuStartupCheck.LoadIcu());

    [Fact]
    public void MissingText_IsAsciiAndNamesThePackages()
    {
        var text = IcuStartupCheck.MissingText;

        Assert.All(text, ch => Assert.True(ch == '\n' || ch is >= ' ' and <= '~', $"not printable ASCII: U+{(int)ch:X4}"));
        Assert.Contains("libicu", text);
        Assert.Contains("dnf install libicu", text);
        Assert.Contains("apt install libicu", text);
        Assert.Contains("apk add icu-libs", text);
        Assert.Equal(Encoding.UTF8.GetBytes(text + "\n"), IcuStartupCheck.MissingTextUtf8.ToArray());
    }

    [Fact]
    public void InvariantText_IsAsciiAndNamesTheVariable()
    {
        var text = IcuStartupCheck.InvariantText;

        Assert.All(text, ch => Assert.True(ch == '\n' || ch is >= ' ' and <= '~', $"not printable ASCII: U+{(int)ch:X4}"));
        Assert.Contains(Invariant, text);
        Assert.Equal(Encoding.UTF8.GetBytes(text + "\n"), IcuStartupCheck.InvariantTextUtf8.ToArray());
    }

    [IcuFact]
    public void Normalises_InTheTestHost() => Assert.True(IcuStartupCheck.Normalises());
}
