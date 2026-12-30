using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>#491 item 3: long options <c>run</c> doesn't know are refused for perl, lua, R, Rscript, osascript and expect too.</summary>
public sealed class ClosedOptionTableTests
{
    [Theory]
    // R's start script runs the program these name.
    [InlineData("R", "-d", "bash -c 'echo {{x}} | rev'", "-f", "x.R")]
    [InlineData("R", "-d", "valgrind", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("R", "--debugger=valgrind", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("R", "--debugger", "valgrind", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("R", "--debugger-args=x", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("R", "--arch=../x", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("R", "-f", "x.R", "--mine", "{{x}}")]
    [InlineData("R", "--gui", "-f", "x.R", "--args", "{{x}}")] // --gui takes -f: no script
    [InlineData("Rscript", "--debugger=valgrind", "x.R", "{{x}}")]
    [InlineData("Rscript", "--arch=../x", "x.R", "{{x}}")]
    // These take the --file= that Rscript adds, and R reads stdin.
    [InlineData("Rscript", "--encoding", "x.R", "{{x}}")]
    [InlineData("Rscript", "--gui", "x.R", "{{x}}")]
    [InlineData("Rscript", "--args", "x.R", "{{x}}")]
    [InlineData("Rscript", "--encoding=", "x.R", "{{x}}")]
    [InlineData("Rscript", "--min-nsize=", "x.R", "{{x}}")]
    // R's start script splits these words.
    [InlineData("Rscript", "--gui=Tk --interactive", "x.R", "{{x}}")]
    [InlineData("Rscript", "--save=x -e code", "x.R", "{{x}}")]
    [InlineData("R", "--gui=Tk --interactive", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("R", "--encoding", "latin1 --interactive", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("R", "--encoding=", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("R", "x -e code", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("R", "-f", "x.R\t--interactive", "--args", "{{x}}")]
    [InlineData("perl", "--evil", "x.pl", "{{x}}")]
    [InlineData("lua", "--evil", "x.lua", "{{x}}")]
    [InlineData("osascript", "--evil", "x.scpt", "{{x}}")]
    [InlineData("expect", "--evil", "x.exp", "{{x}}")]
    public void AnUnknownLongOption_IsRefused(params string[] command) =>
        Assert.NotNull(Validation.GetBlockedInvocation(command));

    [Theory]
    [InlineData("R", "--vanilla", "-q", "-f", "x.R", "--args", "{{x}}", "--mine", "-d")]
    [InlineData("R", "--encoding", "latin1", "--max-ppsize=5000", "-g", "Tk", "--no-echo", "--file=x.R", "--args", "{{x}}")]
    [InlineData("Rscript", "--vanilla", "--encoding=latin1", "--default-packages=stats,utils", "x.R", "{{x}}", "--debugger=mine")]
    [InlineData("R", "-f", "x.R", "--args", "{{x}}", "two words -e")]
    [InlineData("Rscript", "x.R", "{{x}}", "two words -e")]
    [InlineData("Rscript", "--verbose", "--no-init-file", "x.R", "{{x}}")]
    [InlineData("perl", "--", "x.pl", "{{x}}")]
    [InlineData("perl", "x.pl", "--mine", "{{x}}")]
    [InlineData("lua", "x.lua", "--mine", "{{x}}")]
    [InlineData("osascript", "x.scpt", "--mine", "{{x}}")]
    [InlineData("expect", "x.exp", "--mine", "{{x}}")]
    [InlineData("expect", "-f", "x.exp", "{{x}}")]
    [InlineData("zsh", "--no-rcs", "--err-exit", "x.zsh", "{{x}}")]
    public void AKnownOption_OrTheScriptsOwn_IsAllowed(params string[] command) =>
        Assert.True(Validation.GetBlockedInvocation(command) is null, Validation.GetBlockedInvocation(command)?.Reason);
}
