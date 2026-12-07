using TswapCli;
using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T7 item 3 (#180): commands that need no vault work without a home folder. They run
/// through <see cref="CliHost"/>, the binary's own composition (Program.cs only hands it the real
/// process environment), with an environment that has no HOME and no TSWAP_CONFIG_DIR, so the
/// config folder cannot be resolved: only a command that needs a vault may try.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public class VaultFreeCommandTests
{
    private const string TestKeyHex = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

    private static (int Exit, string Out, string Err) Run(Dictionary<string, string?> env, params string[] args)
    {
        env["TSWAP_TEST_KEY"] = TestKeyHex; // never real hardware, even for a command that would reach it
        var console = new FakeConsole("");
        var exit = CliHost.Run(args, console, name => env.GetValueOrDefault(name), isPrivileged: false, processPath: "/usr/local/bin/tswap");
        return (exit, console.OutText, console.ErrorText);
    }

    public static TheoryData<string[]> VaultFreeCommandLines =>
    [
        ["--help"],
        ["-h"],
        ["help"],
        ["init", "--help"],
        ["names", "--help"],
        ["get", "--help"],
        ["prompt"],
        ["prompt-hash"],
        ["completion", "bash"],
        ["installscript"],
        ["-v", "--help"],
        ["--version"],
        ["version"],
    ];

    [UnixTheory("HOME/XDG are the Unix inputs (APPDATA on Windows)")]
    [MemberData(nameof(VaultFreeCommandLines))]
    public void VaultFreeCommand_WorksWithoutAHomeFolder(string[] args)
    {
        var (exit, stdout, stderr) = Run(new(), args);

        Assert.True(exit == 0, $"'{string.Join(' ', args)}' exit {exit}: {stderr}");
        Assert.NotEqual("", stdout.Trim());
        Assert.DoesNotContain("config folder", stderr);
    }

    // The marker that keeps the list above honest: every command marked as needing no vault is
    // one of these, and every other command needs one.
    [Fact]
    public void NeedsVaultMarker_IsFalseExactlyForTheVaultFreeCommands()
    {
        var vaultFree = CommandRegistry.All.Where(c => !c.NeedsVault).Select(c => c.Name).Order().ToArray();

        Assert.Equal(["completion", "installscript", "prompt", "prompt-hash", "version", "yubikey"], vaultFree);
    }

    [UnixFact]
    public void EveryVaultFreeCommand_WorksWithoutAHomeFolder()
    {
        // yubikey setup always ends in a refusal in test mode (the test key's slot is configured and can't be
        // programmed): YubiKeySetup_WithoutAHomeFolder_ChecksNoVaultAndGoesOn covers it. (Brief B3a: extract needs the
        // vault now, so it is no longer vault-free.)
        foreach (var command in CommandRegistry.All.Where(c => !c.NeedsVault && c.Name is not "yubikey"))
        {
            string[] args = command.Name == "completion" ? [command.Name, "bash"] : [command.Name];
            var (exit, _, stderr) = Run(new(), args);
            Assert.True(exit == 0, $"{command.Name}: exit {exit}: {stderr}");
        }
    }

    /// <summary>
    /// Brief T72b (#171): <c>extract rule list</c> never resolves the invoking user's config folder (it needs no vault, and
    /// the rules commands must not reach the user's folders): without a home folder it lists and exits 0.
    /// </summary>
    [UnixFact]
    public void ExtractRuleList_WithoutAHomeFolder_ResolvesNoConfigFolder()
    {
        using var seams = new Extract.RulesSeams(Extract.RulesSeams.Fake(new Extract.FakeRulesFileSystem()));
        var (exit, stdout, stderr) = Run(new(), "extract", "rule", "list");

        Assert.True(exit == 0, $"exit {exit}: {stderr}");
        Assert.Contains("Built-in key words:", stdout);
        Assert.DoesNotContain("config folder", stderr);
    }

    /// <summary>
    /// Brief T72b (#171), changed by brief B3a (owner-sanctioned 2026-12-07): a dry run opens the vault's metadata, so
    /// without a home folder it refuses with the config-folder text, before any input is read. Linux only, as
    /// <see cref="VaultCommand_WithoutAHomeFolder_SaysItCannotDetermineTheConfigFolder"/>: on macOS .NET finds Application
    /// Support without HOME, so the run would reach the real user's folder.
    /// </summary>
    [LinuxFact("only there does a missing HOME leave no config folder")]
    public void Extract_WithoutAHomeFolder_ReadsNoConfigFolder()
    {
        if (Environment.IsPrivilegedProcess)
            return;
        var dir = Directory.CreateTempSubdirectory("tswap-vaultfree-extract-");
        var harden = TswapCli.Commands.ExtractCommand.Harden;
        TswapCli.Commands.ExtractCommand.Harden = _ => { };
        var read = 0;
        TswapCore.Extract.ExtractInputs.BufferObserverForTests = _ => read++;
        try
        {
            var file = Path.Combine(dir.FullName, "clean.yaml");
            File.WriteAllText(file, "replicas: 3\n");
            using var seams = new Extract.RulesSeams(Extract.RulesSeams.Fake(new Extract.FakeRulesFileSystem()));
            var (exit, _, stderr) = Run(new(), "extract", "--dry-run", file);

            Assert.True(exit == 1, $"exit {exit}: {stderr}");
            Assert.Contains("Cannot determine the config folder", stderr);
            Assert.Equal(0, read);
        }
        finally
        {
            TswapCore.Extract.ExtractInputs.BufferObserverForTests = null;
            TswapCli.Commands.ExtractCommand.Harden = harden;
            dir.Delete(true);
        }
    }

    /// <summary>
    /// YubiKey SDK stage 1, task 4: <c>yubikey setup</c> needs no vault. Without a home folder it still reads the key,
    /// and <c>--replace</c> (typed serial at a terminal) warns that it couldn't check a vault and goes on to programming,
    /// which test mode refuses.
    /// </summary>
    [LinuxFact("only there does a missing HOME leave no config folder (see below)")]
    public void YubiKeySetup_WithoutAHomeFolder_ChecksNoVaultAndGoesOn()
    {
        var env = new Dictionary<string, string?> { ["TSWAP_TEST_KEY"] = TestKeyHex };
        var console = new FakeConsole($"{TswapCore.Vault.TestKeyYubiKeyService.Serial1}\n") { IsInputRedirected = false };
        var exit = CliHost.Run(["yubikey", "setup", "--touch", "--replace"], console, name => env.GetValueOrDefault(name),
            isPrivileged: false, processPath: "/usr/local/bin/tswap");

        Assert.Equal(1, exit);
        Assert.Contains("couldn't check whether a vault depends on this key", console.ErrorText);
        Assert.Contains("Cannot determine the config folder", console.ErrorText);
        Assert.Contains("Test mode (TSWAP_TEST_KEY) can't program a YubiKey", console.ErrorText);
    }

    [LinuxFact]
    public void VaultCommand_WithoutAHomeFolder_SaysItCannotDetermineTheConfigFolder()
    {
        // Linux only: the folder comes from XDG_CONFIG_HOME/HOME there. On macOS .NET asks the OS
        // for Application Support (not HOME), and on Windows for %APPDATA%, so both still find one.

        var (exit, _, stderr) = Run(new(), "names");

        Assert.Equal(1, exit);
        Assert.Contains("Cannot determine the config folder", stderr);
        Assert.Contains("TSWAP_CONFIG_DIR", stderr);
    }

    // XDG Base Directory spec (#180's comment): a relative XDG_CONFIG_HOME is ignored.
    [LinuxFact("macOS and Windows take .NET's folder (not XDG)")]
    public void RelativeXdgConfigHome_FallsBackToHomeDotConfig()
    {
        var dir = CliEnvironment.ApplicationDataDir(name => name switch
        {
            "XDG_CONFIG_HOME" => "relative/config",
            "HOME" => "/home/alice",
            _ => null,
        });

        Assert.Equal("/home/alice/.config", dir);
    }

    [LinuxFact]
    public void AbsoluteXdgConfigHome_IsUsed()
    {
        var dir = CliEnvironment.ApplicationDataDir(name => name switch
        {
            "XDG_CONFIG_HOME" => "/srv/cfg",
            "HOME" => "/home/alice",
            _ => null,
        });

        Assert.Equal("/srv/cfg", dir);
    }

    [LinuxFact]
    public void RelativeXdgConfigHome_WithoutHome_CannotDetermine_NamingXdg()
    {
        var (exit, _, stderr) = Run(new() { ["XDG_CONFIG_HOME"] = "relative/config" }, "names");

        Assert.Equal(1, exit);
        Assert.Contains("Cannot determine the config folder", stderr);
        Assert.Contains("XDG_CONFIG_HOME", stderr);
    }

    // With the folder resolvable, a vault command reaches the vault through the same host.
    [Fact]
    public void VaultCommand_WithTswapConfigDir_RunsThroughTheHost()
    {
        var dir = Path.Combine(Path.GetTempPath(), "tswap-host-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            var env = new Dictionary<string, string?> { ["TSWAP_CONFIG_DIR"] = dir };
            Assert.Equal(0, Run(env, "init", "--yubikey").Exit);
            Assert.Equal(0, Run(env, "create", "host-secret").Exit);

            var (exit, stdout, stderr) = Run(env, "names");

            Assert.True(exit == 0, stderr);
            Assert.Contains("host-secret", stdout);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, true);
        }
    }
}
