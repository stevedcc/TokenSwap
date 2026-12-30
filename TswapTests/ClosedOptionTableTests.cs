using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>#491 item 3: long options <c>run</c> doesn't know are refused for perl, lua, R, Rscript, osascript and expect too.</summary>
public sealed class ClosedOptionTableTests
{
    [Theory]
    // R's start script runs the program these name.
    [InlineData("doesn't know '-d'", "R", "-d", "bash -c 'echo {{x}} | rev'", "-f", "x.R")]
    [InlineData("doesn't know '-d'", "R", "-d", "valgrind", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("doesn't know '--debugger'", "R", "--debugger=valgrind", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("doesn't know '--debugger'", "R", "--debugger", "valgrind", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("doesn't know '--debugger-args'", "R", "--debugger-args=x", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("doesn't know '--arch'", "R", "--arch=../x", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("doesn't know '--mine'", "R", "-f", "x.R", "--mine", "{{x}}")]
    [InlineData("doesn't know '--quiet'", "R", "--quiet=1", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("doesn't know '--debugger'", "Rscript", "--debugger=valgrind", "x.R", "{{x}}")]
    [InlineData("doesn't know '--arch'", "Rscript", "--arch=../x", "x.R", "{{x}}")]
    [InlineData("doesn't know '--args'", "Rscript", "--args", "x.R", "{{x}}")]
    [InlineData("splits this word", "Rscript", "--save=x -e code", "x.R", "{{x}}")]
    [InlineData("doesn't know '--default-packages'", "Rscript", "--default-packages", "x.R", "{{x}}")]
    // These take the next word: the script's option, or the --file= that Rscript adds; then R reads stdin.
    [InlineData("'R --gui' needs a plain value", "R", "--gui", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("'R -g' needs a plain value", "R", "-g", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("'R --encoding' needs a plain value", "R", "--encoding=", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("'R --encoding' needs a plain value", "R", "--encoding", "", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("'Rscript --encoding=' needs a plain value", "Rscript", "--encoding", "x.R", "{{x}}")]
    [InlineData("'Rscript --encoding=' needs a plain value", "Rscript", "--encoding=", "x.R", "{{x}}")]
    [InlineData("'Rscript --gui=' needs a plain value", "Rscript", "--gui", "x.R", "{{x}}")]
    [InlineData("'Rscript --min-nsize=' needs a plain value", "Rscript", "--min-nsize=", "x.R", "{{x}}")]
    // R's start script splits these words.
    [InlineData("splits this word", "Rscript", "--gui=Tk --interactive", "x.R", "{{x}}")]
    [InlineData("splits this word", "R", "--gui=Tk --interactive", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("'R --encoding' needs a plain value", "R", "--encoding", "latin1 --interactive", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("splits this word", "R", "x -e code", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("splits this word", "R", "-q -d gdb", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("splits this word", "R", "-f x.R", "--args", "{{x}}")]
    [InlineData("splits this word", "Rscript", "x.R\t-e\tcode", "{{x}}")]
    [InlineData("splits this word", "Rscript", "x.R\n-e\ncode", "{{x}}")]
    [InlineData("splits this word", "Rscript", "-q\t-d\tgdb", "{{x}}")]
    [InlineData("splits this word", "Rscript", "--default-packages=x -e cat(1)", "x.R", "{{x}}")]
    [InlineData("splits this word", "Rscript", "--default-packages=x --interactive", "x.R", "{{x}}")]
    [InlineData("'R CMD' runs the program", "R", "-f", "x.R", "CMD", "watch", "{{x}}")]
    [InlineData("'R CMD' runs the program", "R", "--vanilla", "CMD", "awk", "{{x}}")]
    [InlineData("empty script name", "R", "", "-f", "x.R", "--args", "{{x}}")]
    [InlineData("doesn't know", "perl", "--evil", "x.pl", "{{x}}")]
    [InlineData("doesn't know", "lua", "--evil", "x.lua", "{{x}}")]
    [InlineData("doesn't know", "osascript", "--evil", "x.scpt", "{{x}}")]
    [InlineData("doesn't know", "expect", "--evil", "x.exp", "{{x}}")]
    public void AnUnknownOption_OrAValueOrWordThatIsSplit_IsRefused(string reason, params string[] command)
    {
        var blocked = Validation.GetBlockedInvocation(command);
        Assert.NotNull(blocked);
        Assert.Equal(command[0], blocked.Program);
        Assert.Contains(reason, blocked.Reason, StringComparison.Ordinal);
    }

    // A placeholder is judged once it is filled.
    [Theory]
    [InlineData("--gui=Tk")]
    [InlineData("--gui={{o}}")]
    public void AWordWithAPlaceholder_WaitsForItsValue(string option) =>
        Assert.Null(Validation.GetBlockedInvocation(["R", option, "-f", "x.R", "--args", "{{x}}"]));

    [Theory]
    [InlineData("R", "--vanilla", "-q", "-f", "x.R", "--args", "{{x}}", "--mine", "-d")]
    [InlineData("R", "--encoding", "latin1", "--max-ppsize=5000", "-g", "Tk", "--no-echo", "--file=x.R", "--args", "{{x}}")]
    [InlineData("Rscript", "--vanilla", "--encoding=latin1", "--default-packages=stats,utils", "x.R", "{{x}}", "--debugger=mine")]
    [InlineData("R", "-f", "x.R", "--args", "{{x}}", "two words -e")]
    [InlineData("Rscript", "x.R", "{{x}}", "two words -e")]
    [InlineData("Rscript", "my script.R", "{{x}}", "a\tb")] // spaces in the script's name are kept together
    [InlineData("perl", "--version", "x.pl", "{{x}}")]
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
