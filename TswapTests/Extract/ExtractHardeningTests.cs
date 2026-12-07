using TswapCore.Agent;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Brief T72b (#171), Task 4: <see cref="ProcessHardening.HardenExtract"/>, each step best effort with one warning.</summary>
public class ExtractHardeningTests
{
    private static ProcessHardening.Steps Steps(bool ok) => new(() => ok, () => ok, () => ok, () => ok);

    [Theory]
    [InlineData(ProcessHardening.Platform.Linux, ProcessHardening.ExtractNonDumpableWarning)]
    [InlineData(ProcessHardening.Platform.MacOs, ProcessHardening.DenyAttachWarning)]
    [InlineData(ProcessHardening.Platform.Windows, ProcessHardening.DenyProcessAccessWarning)]
    public void AFailingStep_WarnsOnce_AndDoesntThrow(ProcessHardening.Platform platform, string expected)
    {
        var warnings = new List<string>();
        ProcessHardening.HardenExtract(warnings.Add, Steps(false), platform);
        Assert.Equal([expected], warnings);
    }

    [Fact]
    public void TheMacAndWindowsTexts_AreHardenHolders()
    {
        var warnings = new List<string>();
        ProcessHardening.HardenHolder(warnings.Add, new(() => true, () => false, () => true, () => false), ProcessHardening.Platform.MacOs);
        ProcessHardening.HardenHolder(warnings.Add, new(() => true, () => false, () => true, () => false), ProcessHardening.Platform.Windows);
        Assert.Equal([ProcessHardening.DenyAttachWarning, ProcessHardening.DenyProcessAccessWarning], warnings);
    }

    [Theory]
    [InlineData(ProcessHardening.Platform.Linux)]
    [InlineData(ProcessHardening.Platform.MacOs)]
    [InlineData(ProcessHardening.Platform.Windows)]
    public void AWorkingStep_WarnsNothing(ProcessHardening.Platform platform)
    {
        var warnings = new List<string>();
        ProcessHardening.HardenExtract(warnings.Add, Steps(true), platform);
        Assert.Empty(warnings);
    }

    [Fact]
    public void AThrowingStep_IsAWarning()
    {
        var warnings = new List<string>();
        ProcessHardening.HardenExtract(warnings.Add, new(() => throw new InvalidOperationException(), () => true, () => true, () => true),
            ProcessHardening.Platform.Linux);
        Assert.Equal([ProcessHardening.ExtractNonDumpableWarning], warnings);
    }
}
