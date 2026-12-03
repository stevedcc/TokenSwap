using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T69 Task 2: the options of <c>run</c>'s trusted wrappers (sudo, doas, timeout, nice, nohup, setsid, time,
/// stdbuf, ionice, flock, chroot, chrt) are read with each parser's real arity, an option word the check can't explain
/// is refused, and the walk lands on the command the wrapper really runs.
/// </summary>
public class RunWrapperOptionsTests
{
    [Theory]
    [InlineData("bash", "flock", "--start", "0", "/run/lock/x", "bash", "-c", "echo {{x}}")] // W1
    [InlineData("bash", "flock", "--length", "10", "/run/lock/x", "bash", "-c", "echo {{x}}")] // W2
    [InlineData("sh", "flock", "--fd=3", "sh", "-ec", "echo {{x}}")] // W3
    [InlineData("bash", "chrt", "-d", "-P", "1000000", "0", "bash", "-c", "echo {{x}}")] // W4
    [InlineData("bash", "chrt", "-r", "-X", "512", "10", "bash", "-c", "echo {{x}}")] // W5
    [InlineData("bash", "chrt", "-o", "bash", "-c", "echo {{x}}")] // W6
    [InlineData("bash", "sudo", "-c", "staff", "bash", "-c", "echo {{x}}")] // W7
    [InlineData("sudo", "sudo", "-c", "staff", "-s", "echo {{x}}")] // W8
    [InlineData("bash", "sudo", "--login-class", "staff", "bash", "-c", "echo {{x}}")] // W9
    [InlineData("bash", "time", "--output-file", "/tmp/t", "bash", "-c", "echo {{x}}")] // W10
    [InlineData("bash", "timeout", "-fk", "5", "10", "bash", "-c", "echo {{x}}")] // W11
    [InlineData("bash", "sudo", "-nu", "root", "bash", "-c", "echo {{x}}")] // W12
    [InlineData("timeout", "timeout", "--sig", "KILL", "5", "./tool", "{{x}}")] // W13
    [InlineData("nice", "nice", "--niceness", "5", "./tool", "{{x}}")] // W14
    [InlineData("nice", "sudo", "nice", "--sig", "./tool", "{{x}}")] // W15
    [InlineData("sudo", "sudo", "-nc", "staff", "-s", "echo {{x}}")] // W16
    [InlineData("sudo", "sudo", "A=B", "-s", "rev", "{{x}}")] // W17
    [InlineData("sudo", "sudo", "A=B", "-c", "staff", "-s", "rev", "{{x}}")] // W18
    [InlineData("sh", "flock", "--fd=3", "sh", "-c", "echo {{x}}")] // W19
    [InlineData("flock", "flock", "-", "sh", "-ec", "echo {{x}}")] // W20
    [InlineData("sudo", "sudo", "-n")] // W21
    [InlineData("sudo", "sudo", "-h", "host")] // W22
    [InlineData("sudo", "sudo", "A=B")] // W23
    [InlineData("sudo", "sudo")] // W24
    [InlineData("bash", "chroot", "--", "-d", "bash", "-c", "echo {{x}}")] // W25
    [InlineData("flock", "flock", "--", "/tmp/lock", "-c", "echo {{x}}")] // W27
    [InlineData("bash", "chrt", "-o", "--", "--", "bash", "-c", "echo {{x}}")] // W28
    [InlineData("bash", "chrt", "-b", "--", "--", "bash", "-c", "echo {{x}}")] // W29
    [InlineData("bash", "chrt", "--", "10", "bash", "-c", "echo {{x}}")] // W30
    [InlineData("bash", "chrt", "-f", "--", "10", "--", "bash", "-c", "echo {{x}}")] // W32
    [InlineData("bash", "chrt", "-r", "--", "10", "--", "bash", "-c", "echo {{x}}")] // W33
    [InlineData("bash", "chrt", "10", "--", "bash", "-c", "echo {{x}}")] // W34
    public void AWrapperCommandTheWalkMustReach_IsRefused(string program, params string[] argv)
    {
        var blocked = Validation.GetBlockedInvocation(argv);

        Assert.NotNull(blocked);
        Assert.Equal(program, blocked.Program);
    }

    // W13, W14, W15 and W20: the closing rule's reason, behind another wrapper too.
    [Theory]
    [InlineData("", "timeout", "--sig", "KILL", "5", "./tool", "{{x}}")] // W13
    [InlineData("", "nice", "--niceness", "5", "./tool", "{{x}}")] // W14
    [InlineData("'sudo' runs 'nice'", "sudo", "nice", "--sig", "./tool", "{{x}}")] // W15
    [InlineData("", "flock", "-", "sh", "-ec", "echo {{x}}")] // W20
    public void AnOptionTheCheckCantExplain_NamesTheOption(string prefix, params string[] argv)
    {
        var blocked = Validation.GetBlockedInvocation(argv);

        Assert.NotNull(blocked);
        Assert.Contains("an option tswap doesn't know", blocked.Reason);
        Assert.StartsWith(prefix, blocked.Reason, StringComparison.Ordinal);
    }

    // W25: after '--' the walk lands on bash's inline code.
    [Fact]
    public void AfterTheEndOfOptions_TheWalkReadsOperands()
    {
        var blocked = Validation.GetBlockedInvocation(["chroot", "--", "-d", "bash", "-c", "echo {{x}}"]);

        Assert.NotNull(blocked);
        Assert.Contains("runs inline code", blocked.Reason);
    }

    [Theory]
    [InlineData("flock", "-n", "/run/lock/x", "./tool", "{{x}}")] // WL1
    [InlineData("flock", "--start", "0", "/run/lock/x", "./tool", "{{x}}")] // WL2
    [InlineData("flock", "--fd", "3", "./tool", "{{x}}")] // WL3
    [InlineData("chrt", "-o", "./tool", "{{x}}")] // WL4
    [InlineData("chrt", "-f", "10", "./tool", "{{x}}")] // WL4
    [InlineData("sudo", "-c", "staff", "./tool", "{{x}}")] // WL5
    [InlineData("sudo", "-nu", "deploy", "./tool", "{{x}}")] // WL5
    [InlineData("sudo", "--preserve-env=PATH", "./tool", "{{x}}")] // WL5
    [InlineData("timeout", "-s", "KILL", "5", "./tool", "{{x}}")] // WL6
    [InlineData("timeout", "-sKILL", "5", "./tool", "{{x}}")] // WL6
    [InlineData("timeout", "--signal=KILL", "5", "./tool", "{{x}}")] // WL6
    [InlineData("timeout", "--preserve-status", "5", "./tool", "{{x}}")] // WL6
    [InlineData("nice", "-n", "5", "./tool", "{{x}}")] // WL7
    [InlineData("nice", "-10", "./tool", "{{x}}")] // WL7
    [InlineData("nice", "--5", "./tool", "{{x}}")] // WL7
    [InlineData("time", "-v", "./tool", "{{x}}")] // WL8
    [InlineData("time", "--output-file", "/tmp/t", "./tool", "{{x}}")] // WL8
    [InlineData("setsid", "-w", "./tool", "{{x}}")] // WL9
    [InlineData("stdbuf", "-oL", "./tool", "{{x}}")] // WL9
    [InlineData("ionice", "-c2", "-n0", "./tool", "{{x}}")] // WL9
    [InlineData("doas", "-n", "./tool", "{{x}}")] // WL9
    [InlineData("chroot", "--skip-chdir", "/", "./tool", "{{x}}")] // WL9
    [InlineData("nohup", "./tool", "{{x}}")] // WL9
    [InlineData("timeout", "-s9", "5", "./tool", "{{x}}")] // WL10
    [InlineData("nice", "-n5", "./tool", "{{x}}")] // WL10
    [InlineData("nice", "-+5", "./tool", "{{x}}")] // WL10
    [InlineData("sudo", "-hhost", "./tool", "{{x}}")] // WL10
    [InlineData("ionice", "-c2n0", "./tool", "{{x}}")] // WL10
    [InlineData("sudo", "-u", "{{x}}", "./tool")] // WL11
    [InlineData("sudo", "-{{x}}", "./tool")] // WL11
    [InlineData("sudo", "-e")] // WL12
    [InlineData("sudo", "-v")] // WL12
    [InlineData("sudo", "-l")] // WL12
    [InlineData("sudo", "-k")] // WL12
    [InlineData("sudo", "-K")] // WL12
    [InlineData("sudo", "-V")] // WL12
    [InlineData("sudo", "-h")] // WL12
    [InlineData("sudo", "-h", "-n")] // WL12
    public void AWrapperOptionTheCheckModels_IsAllowed(params string[] argv)
    {
        Assert.Null(Validation.GetBlockedInvocation(argv));
    }
}
