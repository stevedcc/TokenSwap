using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>#491: an interpreter installed under a name with its version is checked as the interpreter, where a program stands.</summary>
public sealed class VersionedInterpreterTests
{
    [Theory]
    [InlineData("node", "node-22", "-e", "console.log('{{x}}')")]
    [InlineData("node", "/usr/bin/node-v22.1.0", "-e", "1", "{{x}}")]
    [InlineData("perl", "perl5.42.3", "-e", "print '{{x}}'")]
    [InlineData("ruby", "ruby3.3", "-e", "puts '{{x}}'")]
    [InlineData("ruby", "ruby33", "-e", "puts '{{x}}'")]
    [InlineData("lua", "lua5.4", "-e", "print('{{x}}')")]
    [InlineData("luajit", "luajit-2.1.1767980792", "-e", "print('{{x}}')")]
    [InlineData("luajit", "luajit-2.1.0-beta3", "-e", "print('{{x}}')")]
    [InlineData("php", "php8.3", "-r", "echo '{{x}}';")]
    [InlineData("tclsh", "tclsh8.6")]
    [InlineData("tclsh", "tclsh86t.exe")]
    [InlineData("irb", "irb3.3", "s.rb", "{{x}}")]
    [InlineData("bash", "bash-5.2", "-c", "echo {{x}}")]
    [InlineData("node", "node_22", "-e", "1", "{{x}}")]
    [InlineData("node", "node-22-alpha1", "-e", "1", "{{x}}")]
    [InlineData("perl", "perl5.42.3trc1", "-e", "1", "{{x}}")]
    [InlineData("node", "node-22-rc-1", "-e", "1", "{{x}}")]
    [InlineData("node", "node-22:1", "-e", "1", "{{x}}")]
    [InlineData("python", "docker.io/python-3.12:1@sha256:0123", "-c", "1", "{{x}}")]
    [InlineData("Rscript", "Rscript-4.3", "-e", "print('{{x}}')")]
    [InlineData("python", "python3.13d", "-c", "print('{{x}}')")]
    [InlineData("perl", "perl-5.42.0rc1", "-e", "1", "{{x}}")]
    [InlineData("php", "php8.3-debian", "-r", "echo '{{x}}';")]
    [InlineData("python", "python-3.12", "-c", "print('{{x}}')")]
    [InlineData("gawk", "gawk-5.1.0", "BEGIN { print }", "{{x}}")]
    [InlineData("R", "R-4.3", "-e", "print('{{x}}')")]
    public void AVersionInTheProgramsName_IsLeftOut(string program, params string[] command) =>
        Assert.Equal(program, Validation.GetBlockedInvocation(command)?.Program);

    [Theory]
    [InlineData("perl", "sudo", "perl5.42.3", "-e", "print '{{x}}'")]
    [InlineData("node", "nice", "-n", "5", "node-22", "-e", "1", "{{x}}")]
    [InlineData("node", "sudo", "node-22:1", "-e", "1", "{{x}}")]
    [InlineData("lua", "timeout", "5", "lua5.4", "-e", "1", "{{x}}")]
    // An option tswap can't explain may take the next word: any later word may be the program.
    [InlineData("node", "bwrap", "--ro-bind", "/", "/", "node-22", "-e", "1", "{{x}}")]
    [InlineData("node", "bwrap", "--ro-bind", "/", "/", "node-22:1", "-e", "1", "{{x}}")]
    [InlineData("node", "exec", "-a", "foo", "node-22", "-e", "1", "{{x}}")]
    [InlineData("perl", "valgrind", "--suppressions", "/tmp/s", "perl5.42.3", "-e", "1", "{{x}}")]
    [InlineData("node", "firejail", "--profile", "/tmp/p", "node-22", "-e", "1", "{{x}}")]
    [InlineData("ruby", "find", ".", "-exec", "ruby3.3", "-e", "1", "{{x}}", ";")]
    public void BehindAWrapper_Too(string program, params string[] command) =>
        Assert.Equal(program, Validation.GetBlockedInvocation(command)?.Program);

    [Fact]
    public void AVeryLongName_CostsNothing()
    {
        var watch = System.Diagnostics.Stopwatch.StartNew();
        Assert.Null(Validation.GetBlockedInvocation([new string('1', 80_000) + "x", "{{x}}"]));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), watch.Elapsed.ToString()); // minutes without the limit
    }

    [Theory]
    [InlineData("node-22", "s.js", "{{x}}")]
    [InlineData("sudo", "perl5.42.3", "s.pl", "{{x}}")]
    [InlineData("kubectl", "drain", "node-1", "--token", "{{x}}")]
    [InlineData("kubectl", "label", "node", "node1", "-e", "{{x}}")]
    [InlineData("mytool", "node-1", "-e", "{{x}}")]
    [InlineData("ansible", "node-1", "-e", "{{x}}")]
    [InlineData("r2", "-e", "x", "{{x}}")]
    [InlineData("cmd2", "-c", "{{x}}")]
    [InlineData("python3-config", "--cflags", "{{x}}")]
    [InlineData("python3.12-config", "--cflags", "{{x}}")]
    [InlineData("strace", "kubectl", "drain", "node-1", "--token", "{{x}}")]
    [InlineData("docker", "run", "img", "node-22", "-e", "1", "{{x}}")] // docs/security-model.md
    [InlineData("curl", "-e", "x", "node-1:9100", "{{x}}")]
    [InlineData("node-exporter", "-e", "{{x}}")]
    [InlineData("sha256", "-c", "{{x}}")]
    public void AScript_AMachinesName_OrAnotherProgram_IsAllowed(params string[] command) =>
        Assert.True(Validation.GetBlockedInvocation(command) is null, Validation.GetBlockedInvocation(command)?.Reason);

    [Fact]
    public void AFileToken_IsRefusedWithThem_ButNotWithAMachinesName()
    {
        Assert.Equal("node-22", Validation.GetFileTokenRefusal(["node-22", "s.js", "{{@f}}"])?.Program);
        Assert.Equal("perl5.42.3", Validation.GetFileTokenRefusal(["nice", "perl5.42.3", "s.pl", "{{@f}}"])?.Program);
        Assert.Equal("R-4.3", Validation.GetFileTokenRefusal(["sudo", "R-4.3", "-f", "s.R", "{{@f}}"])?.Program);
        Assert.Null(Validation.GetFileTokenRefusal(["r2", "{{@f}}"]));
        Assert.Null(Validation.GetFileTokenRefusal(["cmd2", "{{@f}}"]));
        Assert.Null(Validation.GetFileTokenRefusal(["helm", "upgrade", "node-1", "./chart", "-f", "{{@f}}"]));
    }
}
