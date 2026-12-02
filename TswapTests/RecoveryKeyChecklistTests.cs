using TswapCli.Commands;
using Xunit;

namespace TswapTests;

/// <summary>
/// Issue #460: init's recovery-key checklist asks for one safe offline copy, never suggests a Git repository, and says
/// why not there (or as a plain file in a synced folder). Both paths (the key printed, or written to a file) end with
/// the same list.
/// </summary>
public sealed class RecoveryKeyChecklistTests
{
    /// <summary>The expected block, written out here (not taken from production code).</summary>
    internal const string Checklist =
        "\nKeep at least one copy somewhere safe and offline, for example:\n" +
        "  [ ] a password manager (Bitwarden, 1Password)\n" +
        "  [ ] a printed copy in a home safe\n" +
        "  [ ] a second printed copy, kept off-site\n" +
        "Not in a Git repository or as a plain file in a synced folder: copies there\n" +
        "spread to clones, mirrors and backups that you can't track or erase.\n";

    [Fact]
    public void Checklist_KeyPrinted_EndsWithTheList()
    {
        var console = new FakeConsole("");

        InitCommand.PrintRecoveryKeyBackupWarning(console, "tswap", new byte[32], "X");

        var stdout = console.Out.ToString()!.ReplaceLineEndings("\n");
        Assert.EndsWith(Checklist, stdout);
        Assert.DoesNotContain("required", stdout);
        Assert.DoesNotContain("[ ] Git", stdout);
    }

    [Fact]
    public void Checklist_KeyInAFile_SameList_PointsAtIt()
    {
        var console = new FakeConsole("");

        InitCommand.PrintRecoveryKeyBackupWarning(console, "tswap", new byte[32], "X", keyFile: "/x/recovery-key");

        var stdout = console.Out.ToString()!.ReplaceLineEndings("\n");
        Assert.EndsWith(Checklist, stdout);
        Assert.Contains("Recovery private key written to /x/recovery-key (readable by you only). Move it offline now, " +
                        "to one of the places below, and delete it here: tswap keeps no copy.", stdout);
    }
}
