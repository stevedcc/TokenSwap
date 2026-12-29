using System.Diagnostics;
using TswapCli;
using Xunit;

namespace TswapTests;

/// <summary>
/// #495, end to end through the built binary, on every OS: in .NET's invariant mode, where <c>string.Normalize</c> does
/// nothing and says nothing, tswap refuses to start.
/// </summary>
[Trait("Category", "E2E")]
public class InvariantModeEndToEndTests(TswapBinaryFixture binary) : IClassFixture<TswapBinaryFixture>
{
    [Theory]
    [InlineData("1", true)]
    [InlineData("true", true)]
    [InlineData("TRUE", true)]
    [InlineData("0", false)]
    [InlineData(null, false)]
    public void InvariantMode_Refuses(string? variable, bool refuses)
    {
        var psi = new ProcessStartInfo(binary.BinaryPath, "--version")
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        psi.Environment.Remove("DOTNET_SYSTEM_GLOBALIZATION_INVARIANT");
        if (variable is not null)
            psi.Environment["DOTNET_SYSTEM_GLOBALIZATION_INVARIANT"] = variable;
        using var p = Process.Start(psi)!;
        var error = p.StandardError.ReadToEndAsync();
        var stdout = p.StandardOutput.ReadToEnd();
        p.WaitForExit();

        Assert.True(p.ExitCode == (refuses ? 1 : 0), $"exit {p.ExitCode}\nstdout: {stdout}\nstderr: {error.Result}");
        Assert.Equal(refuses ? IcuStartupCheck.InvariantText + "\n" : "", error.Result);
        Assert.Equal(refuses, stdout.Length == 0);
    }
}
