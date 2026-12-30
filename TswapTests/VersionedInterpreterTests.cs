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
    [InlineData("python", "python-3.12", "-c", "print('{{x}}')")]
    [InlineData("gawk", "gawk-5.1.0", "BEGIN { print }", "{{x}}")]
    [InlineData("R", "R-4.3", "-e", "print('{{x}}')")]
    public void AVersionInTheProgramsName_IsLeftOut(string program, params string[] command) =>
        Assert.Equal(program, Validation.GetBlockedInvocation(command)?.Program);

    [Theory]
    [InlineData("sudo", "perl5.42.3", "-e", "print '{{x}}'")]
    [InlineData("nice", "-n", "5", "node-22", "-e", "1", "{{x}}")]
    [InlineData("timeout", "5", "env", "A=b", "lua5.4", "-e", "1", "{{x}}")]
    [InlineData("find", ".", "-exec", "ruby3.3", "-e", "1", "{{x}}", ";")]
    public void BehindAWrapper_Too(params string[] command) =>
        Assert.NotNull(Validation.GetBlockedInvocation(command));

    [Theory]
    [InlineData("node-22", "s.js", "{{x}}")]
    [InlineData("sudo", "perl5.42.3", "s.pl", "{{x}}")]
    [InlineData("kubectl", "drain", "node-1", "--token", "{{x}}")]
    [InlineData("kubectl", "label", "node", "node1", "-e", "{{x}}")]
    [InlineData("mytool", "node-1", "-e", "{{x}}")]
    [InlineData("ansible", "node-1", "-e", "{{x}}")]
    [InlineData("r2", "-e", "x", "{{x}}")]
    [InlineData("node-exporter", "-e", "{{x}}")]
    [InlineData("sha256", "-c", "{{x}}")]
    public void AScript_AMachinesName_OrAnotherProgram_IsAllowed(params string[] command) =>
        Assert.True(Validation.GetBlockedInvocation(command) is null, Validation.GetBlockedInvocation(command)?.Reason);

    [Fact]
    public void AFileToken_IsRefusedWithThem_ButNotWithAMachinesName()
    {
        Assert.NotNull(Validation.GetFileTokenRefusal(["node-22", "s.js", "{{@f}}"]));
        Assert.NotNull(Validation.GetFileTokenRefusal(["nice", "perl5.42.3", "s.pl", "{{@f}}"]));
        Assert.Null(Validation.GetFileTokenRefusal(["helm", "upgrade", "node-1", "./chart", "-f", "{{@f}}"]));
    }
}
