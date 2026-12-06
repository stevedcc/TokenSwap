using System.Diagnostics;
using TswapCore;
using TswapCore.Broker;
using Xunit;

namespace TswapTests;

/// <summary>
/// Upgrading over a running tswap (an unlock agent, a broker) and the broker's SELinux pieces (owner, 2026-11-03,
/// after the #224 router test): binaries are replaced by rename, never overwritten in place; on Linux the broker's
/// labelled copy and its module follow the binary; a running agent or broker is named, never restarted.
/// </summary>
public class InstallScriptUpgradeTests
{
    internal const string Cil = "(type tswap_broker_t)\n; a comment with 'quotes' and $dollars\n";

    // ── Every generated bash script is valid bash ─────────────────────────────

    [UnixFact("no bash")]
    public void TheBashScripts_PassBashSyntaxCheck()
    {
        foreach (var script in new[] { InstallScript.GetBashScript("/tmp/tswap", Cil), InstallScript.GetBashScript("/tmp/tswap"),
                     InstallScript.GetMacOSScript("/tmp/tswap", [1, 2, 3]) })
        {
            var (exit, error) = Bash(["-n"], script);
            Assert.True(exit == 0, $"bash -n failed: {error}");
        }
    }

    // ── Replacing a binary that is running ────────────────────────────────────

    [LinuxFact]
    public void InstallBinary_ReplacesARunningBinary_AndTheRunningProcessKeepsGoing()
    {
        // What install_binary must do. On Linux `cp -f` already survives a running target (it unlinks and
        // recreates on ETXTBSY), so this pins the function, not a Linux regression; the hazard it removes is
        // macOS's in-place rewrite of a running binary (and the Secure Enclave library), which CI can't provoke.
        // The stand-in is a copy of bash, blocked reading its stdin: a multi-call binary (26.04's uutils `sleep`)
        // picks its tool from its own file name and exits at once under the name `tswap` (#339).
        var dir = Directory.CreateTempSubdirectory("tswap-install-").FullName;
        try
        {
            var target = Path.Combine(dir, "tswap");
            File.Copy("/bin/bash", target);
            var oldBinary = BrokerNative.RealPath(target);
            var start = new ProcessStartInfo(target) { UseShellExecute = false, RedirectStandardInput = true };
            start.ArgumentList.Add("-c");
            start.ArgumentList.Add("read -r _");
            using var running = Process.Start(start)!;
            var source = Path.Combine(dir, "new-tswap");
            File.WriteAllText(source, "#!/bin/sh\necho new\n");

            // The function exactly as the Linux script defines it, then one call (no sudo).
            var function = FunctionText(InstallScript.GetBashScript("/tmp/tswap"), "install_binary");
            var (exit, error) = Bash(["-c", function + $"\ninstall_binary '{source}' '{target}'"], "");

            Assert.True(exit == 0, $"install_binary failed: {error}");
            Assert.Equal("#!/bin/sh\necho new\n", File.ReadAllText(target));
            Assert.False(running.HasExited, "the running process was killed");
            Assert.Equal(oldBinary + " (deleted)", new FileInfo($"/proc/{running.Id}/exe").LinkTarget);
            Assert.Empty(Directory.GetFiles(dir, "tswap.new.*")); // no temp file left
            running.Kill();
            running.WaitForExit();
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void TheScripts_NeverOverwriteAnInstalledBinaryInPlace()
    {
        foreach (var script in new[] { InstallScript.GetBashScript("/tmp/tswap", Cil), InstallScript.GetMacOSScript("/tmp/tswap", [1]) })
        {
            Assert.DoesNotContain("cp -f \"$BINARY\" /usr/local/bin/tswap", script);
            Assert.DoesNotContain("cp -f \"$BINARY\" \"$HOME/.local/bin/tswap\"", script);
            Assert.DoesNotContain("sudo tee /usr/local/bin/libtswapse.dylib", script);
            Assert.Contains("install_binary \"$BINARY\"", script);
        }
    }

    // ── Linux: the broker's labelled copy and module ──────────────────────────

    [Fact]
    public void Linux_RefreshesTheBrokerCopy_OnlyWhenItExists_ThenRestoresItsLabel()
    {
        var script = InstallScript.GetBashScript("/tmp/tswap", Cil);
        var start = script.IndexOf("if [ -e /usr/local/libexec/tswap-broker ]; then\n", StringComparison.Ordinal);
        Assert.True(start >= 0, "no broker-copy step");
        var block = script[start..script.IndexOf("\nfi", start, StringComparison.Ordinal)];
        Assert.Contains("install_binary \"$BINARY\" /usr/local/libexec/tswap-broker sudo", block);
        Assert.Contains("\"$RESTORECON\" -v /usr/local/libexec/tswap-broker", block);
        Assert.Contains("restorecon not found", block); // never a silent unlabelled copy
        Assert.True(block.IndexOf("install_binary", StringComparison.Ordinal) < block.IndexOf("\"$RESTORECON\"", StringComparison.Ordinal),
            "restorecon must label the new copy, so it runs after it");
    }

    [Fact]
    public void Linux_ReinstallsTheEmbeddedModule_OnlyWhenItIsLoaded_UnderItsOwnName()
    {
        var script = InstallScript.GetBashScript("/tmp/tswap", Cil);
        Assert.Contains("\"$SEMODULE\" -l", script);
        Assert.Contains("grep -Ex 'tswap-broker(\\.pp)?'", script);
        // semodule names a module after its file: the file must be tswap-broker.cil (a 2026-11-03 router slip
        // installed tswap-broker-b.cil as a second module).
        Assert.Contains("/tswap-broker.cil\"", script);
        Assert.Contains("\"$SEMODULE\" -i", script);
        Assert.Contains(Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Cil)), script);
        // The module first: it carries the file context that restorecon applies to the copy.
        Assert.True(script.IndexOf("\"$SEMODULE\" -i", StringComparison.Ordinal) < script.IndexOf("\"$RESTORECON\" -v", StringComparison.Ordinal));
    }

    [Fact]
    public void Linux_WithoutAnEmbeddedModule_HasNoModuleStep_ButStillRefreshesTheCopy()
    {
        var script = InstallScript.GetBashScript("/tmp/tswap");
        Assert.DoesNotContain("-i \"$CIL_DIR", script);
        Assert.DoesNotContain("tswap-broker.cil", script);
        Assert.Contains("/usr/local/libexec/tswap-broker", script);
    }

    [Fact]
    public void Linux_NamesARunningBrokerOrAgent_AndRestartsNothing()
    {
        var script = InstallScript.GetBashScript("/tmp/tswap", Cil);
        Assert.Contains("broker serve", script);
        Assert.Contains("agent serve", script);
        Assert.Contains("systemctl --user restart tswap-broker", script);
        Assert.Contains("tswap agent stop", script);
        Assert.DoesNotMatch(@"\b(?:p?kill|killall)\b", script); // names them, restarts or kills nothing ("skill" is fine)
    }

    [Fact]
    public void TheBrokerEmbeddedModule_IsTheContribFile()
    {
        var resource = InstallScript.BrokerSelinuxModule();
        Assert.NotNull(resource);
        var contrib = File.ReadAllText(Path.Combine(RepoRoot(), "contrib", "selinux", "tswap-broker.cil"));
        Assert.Equal(contrib, resource);
    }

    // ── macOS and Windows: no broker step; the agent is named ─────────────────

    [Fact]
    public void MacOS_HasNoBrokerOrSelinuxStep_ButNamesARunningAgent()
    {
        var script = InstallScript.GetMacOSScript("/tmp/tswap", [1]);
        Assert.DoesNotContain("libexec", script);
        Assert.DoesNotContain("semodule", script);
        Assert.DoesNotContain("restorecon", script);
        Assert.Contains("agent serve", script);
        Assert.Contains("tswap agent stop", script);
    }

    [Fact]
    public void Windows_StopsBeforeCopying_WhenAnAgentRuns()
    {
        var script = InstallScript.GetPowerShellScript();
        Assert.DoesNotContain("semodule", script);
        var check = script.IndexOf("agent\\s+serve", StringComparison.Ordinal);
        Assert.True(check >= 0, "no running-agent check");
        Assert.True(check < script.IndexOf("Copy-Item", StringComparison.Ordinal), "the check must come before the copy (a running exe is locked)");
        Assert.Contains("tswap agent stop", script);
        Assert.Contains("throw \"Stop it first", script); // throw, not exit: a dot-sourced script mustn't close the shell
        Assert.DoesNotContain("exit 1", script);
    }

    // ── Behaviour of the generated pieces ─────────────────────────────────────

    [Theory]
    [InlineData("broker", "/usr/local/libexec/tswap-broker broker serve", true)]
    [InlineData("broker", "/usr/local/bin/tswap broker serve", true)]
    [InlineData("broker", "tswap broker socket add lane1", false)]
    [InlineData("broker", "vim notes/broker serve", false)]
    [InlineData("agent", "/usr/local/bin/tswap agent serve --timeout 8h", true)]
    [InlineData("agent", "/home/u/.local/bin/tswap agent serve", true)]
    [InlineData("agent", "tswap agent stop", false)]
    [InlineData("agent", "tswap agent start", false)]
    public void TheRunningProcessPatterns_MatchRealCommandLines(string kind, string commandLine, bool matches)
    {
        Assert.Equal(matches, System.Text.RegularExpressions.Regex.IsMatch(commandLine, PgrepPattern(InstallScript.GetBashScript("/tmp/tswap", Cil), kind)));
    }

    [Fact]
    public void TheBrokerPattern_MatchesTheShippedUnitsExecStart()
    {
        var unit = File.ReadAllLines(Path.Combine(RepoRoot(), "contrib", "systemd", "tswap-broker.service"));
        var execStart = unit.Single(l => l.StartsWith("ExecStart=", StringComparison.Ordinal))["ExecStart=".Length..];
        Assert.Matches(PgrepPattern(InstallScript.GetBashScript("/tmp/tswap", Cil), "broker"), execStart);
    }

    [Fact]
    public void TheModuleInTheGeneratedScript_DecodesToTheContribFile()
    {
        var module = InstallScript.BrokerSelinuxModule()!;
        var script = InstallScript.GetBashScript("/tmp/tswap", module);
        var payload = System.Text.RegularExpressions.Regex.Match(script, "echo \"([A-Za-z0-9+/=]+)\" \\| base64 -d > \"\\$CIL_DIR/tswap-broker.cil\"");
        Assert.True(payload.Success, "no module payload in the script");
        var decoded = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(payload.Groups[1].Value));
        Assert.Equal(File.ReadAllText(Path.Combine(RepoRoot(), "contrib", "selinux", "tswap-broker.cil")), decoded);
    }

    [LinuxFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void InstallBinary_WorksUnderTheScriptsOwnShellOptions_AndLeavesNoTemp()
    {
        var dir = Directory.CreateTempSubdirectory("tswap-install-").FullName;
        try
        {
            var source = Path.Combine(dir, "src");
            File.WriteAllText(source, "new");
            var target = Path.Combine(dir, "sub", "tswap");
            var (exit, error) = Bash(["-c", "set -euo pipefail\n" + Prelude(InstallScript.GetBashScript("/tmp/tswap")) + $"\ninstall_binary '{source}' '{target}'"], "");

            Assert.True(exit == 0, $"failed: {error}");
            Assert.Equal("new", File.ReadAllText(target));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead |
                         UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute, File.GetUnixFileMode(target));
            Assert.Empty(Directory.GetFiles(Path.Combine(dir, "sub"), "tswap.new.*"));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [UnixFact]
    public void AStopBetweenTheModuleAndTheCopy_SaysToRunAgain_AndTemporaryFilesAreRemoved()
    {
        var dir = Directory.CreateTempSubdirectory("tswap-install-").FullName;
        try
        {
            var leftover = Path.Combine(dir, "leftover");
            File.WriteAllText(leftover, "x");
            var (exit, error) = Bash(["-c", "set -euo pipefail\n" + Prelude(InstallScript.GetBashScript("/tmp/tswap")) +
                                           $"\nCLEANUP+=('{leftover}')\nBROKER_PENDING=1\nfalse"], "");

            Assert.NotEqual(0, exit);
            Assert.Contains("they must match. Run this script again.", error);
            Assert.False(File.Exists(leftover), "the trap didn't remove the temporary file");
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [UnixFact]
    public void ASuccessfulRun_SaysNothingAboutAMismatch()
    {
        var (exit, error) = Bash(["-c", "set -euo pipefail\n" + Prelude(InstallScript.GetBashScript("/tmp/tswap")) + "\nBROKER_PENDING=\"\"\ntrue"], "");
        Assert.Equal(0, exit);
        Assert.DoesNotContain("must match", error);
    }

    [WindowsFact("Windows PowerShell ships with every Windows runner")]
    public void ThePowerShellScript_Parses()
    {
        var path = Path.Combine(Path.GetTempPath(), $"tswap-install-{Guid.NewGuid():N}.ps1");
        File.WriteAllText(path, InstallScript.GetPowerShellScript());
        try
        {
            var psi = new ProcessStartInfo("powershell") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-Command",
                         $"$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{path}', [ref]$null, [ref]$e); if ($e) {{ $e | ForEach-Object {{ $_.ToString() }}; exit 1 }}" })
                psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit();
            Assert.True(p.ExitCode == 0, $"PowerShell parse errors: {output}");
        }
        finally
        {
            File.Delete(path);
        }
    }

    // ── Brief T67 (#465): the Windows script finds tswap.exe when it runs ──────

    /// <summary>
    /// The script's text before the line that starts <c>if ($CopyBinary)</c> (so the cut ends outside every block), then a
    /// line writing what it found to <c>resolved.txt</c> beside the script, run by <paramref name="shell"/> with
    /// <c>-File</c> from a folder named <c>Björn [1]</c>, with a fresh <c>USERPROFILE</c> and a <c>PATH</c> of the shell's
    /// folder, System32 and <paramref name="where"/>'s folder.
    /// </summary>
    [WindowsTheory("Windows PowerShell and pwsh run on Windows only")]
    [InlineData("powershell", "beside")]
    [InlineData("powershell", "on PATH")]
    [InlineData("powershell", "installed")]
    [InlineData("pwsh", "beside")]
    [InlineData("pwsh", "on PATH")]
    [InlineData("pwsh", "installed")]
    public void ThePowerShellScript_FindsTheBinary(string shell, string where)
    {
        using var run = new PowerShellRun(shell);
        var installed = Path.Combine(run.Profile, "AppData", "Local", "Microsoft", "WindowsApps");
        string? extra = null;
        string expectedPath;
        bool expectedCopy;
        switch (where)
        {
            case "beside":
                run.Binary(run.Script);
                run.Binary(run.PathFolder);
                extra = run.PathFolder;
                (expectedPath, expectedCopy) = (Path.Combine(run.Script, "tswap.exe"), true);
                break;
            case "on PATH":
                run.Binary(run.PathFolder);
                extra = run.PathFolder;
                (expectedPath, expectedCopy) = (Path.Combine(run.PathFolder, "tswap.exe"), true);
                break;
            default:
                Directory.CreateDirectory(installed);
                run.Binary(installed);
                extra = installed;
                (expectedPath, expectedCopy) = (Path.Combine(installed, "tswap.exe"), false);
                break;
        }

        var (exit, stdout, stderr) = run.Run(extra);

        Assert.True(exit == 0, $"exit {exit}: {stdout}{stderr}");
        Assert.True(File.Exists(run.Resolved), $"no resolved.txt: {stdout}{stderr}");
        var parts = File.ReadAllText(run.Resolved, System.Text.Encoding.UTF8).Split('|');
        Assert.Equal(2, parts.Length);
        if (where == "installed")
            Assert.Equal(expectedPath, parts[0], ignoreCase: true);
        else
            Assert.Equal(expectedPath, parts[0]);
        Assert.Equal(expectedCopy ? "True" : "False", parts[1]);
        if (where == "on PATH")
            Assert.Contains($"using the one on PATH: {expectedPath}", stdout);
    }

    [WindowsTheory("Windows PowerShell and pwsh run on Windows only")]
    [InlineData("powershell")]
    [InlineData("pwsh")]
    public void ThePowerShellScript_FindsNoBinary_Stops(string shell)
    {
        using var run = new PowerShellRun(shell);

        var (exit, stdout, stderr) = run.Run(extra: null);

        Assert.NotEqual(0, exit);
        Assert.Contains("There is no tswap.exe in this script's folder or on PATH", stdout + stderr);
        Assert.False(File.Exists(run.Resolved), "resolved.txt written: the script went on");
    }

    [Fact]
    public void ThePowerShellScript_CopiesOnlyWhenNotInstalled()
    {
        var script = InstallScript.GetPowerShellScript();
        var copy = script.IndexOf("if ($CopyBinary) {", StringComparison.Ordinal);
        Assert.True(copy >= 0, "no copy branch");
        var elseAt = script.IndexOf("} else {", copy, StringComparison.Ordinal);
        Assert.True(elseAt > copy, "no else branch");
        var elseEnd = script.IndexOf("\n}", elseAt, StringComparison.Ordinal);
        Assert.True(elseEnd > elseAt, "the else branch doesn't end");
        var copyBranch = script[copy..elseAt];
        var elseBranch = script[elseAt..elseEnd];

        Assert.Contains("agent\\s+serve", copyBranch);
        Assert.Contains("Copy-Item", copyBranch);
        Assert.DoesNotContain("agent\\s+serve", elseBranch);
        Assert.DoesNotContain("Copy-Item", elseBranch);
    }

    /// <summary>A fresh set of folders for one run of the cut Windows script, deleted on dispose.</summary>
    private sealed class PowerShellRun : IDisposable
    {
        private readonly string _root = Path.Combine(Path.GetTempPath(), $"tswap-ps-{Guid.NewGuid():N}");
        private readonly string _shell;
        private readonly string _work;

        public PowerShellRun(string shell)
        {
            _shell = FindOnPath(shell + ".exe") ?? throw new Xunit.Sdk.XunitException($"{shell}.exe is not on PATH");
            Script = Path.Combine(_root, "Bj\u00f6rn [1]");
            PathFolder = Path.Combine(_root, "path-x");
            Profile = Path.Combine(_root, "profile");
            _work = Path.Combine(_root, "work");
            // The cut is checked before any folder is made, so a failed check leaves nothing behind.
            var text = InstallScript.GetPowerShellScript();
            var cut = text.IndexOf("\nif ($CopyBinary)", StringComparison.Ordinal);
            Assert.True(cut >= 0, "no line starting 'if ($CopyBinary)'");
            foreach (var folder in new[] { Script, PathFolder, Profile, _work })
                Directory.CreateDirectory(folder);
            File.WriteAllText(Path.Combine(Script, "installTswap.ps1"), text[..(cut + 1)] +
                "[System.IO.File]::WriteAllText([System.IO.Path]::Combine($PSScriptRoot, 'resolved.txt'), \"$Binary|$CopyBinary\")\n");
        }

        /// <summary>The folder holding the script (S).</summary>
        public string Script { get; }

        /// <summary>A folder a row may put on PATH (P).</summary>
        public string PathFolder { get; }

        /// <summary>The child's USERPROFILE (U).</summary>
        public string Profile { get; }

        public string Resolved => Path.Combine(Script, "resolved.txt");

        public void Binary(string folder) => File.WriteAllBytes(Path.Combine(folder, "tswap.exe"), [0x4D, 0x5A]);

        public (int Exit, string Out, string Error) Run(string? extra)
        {
            var psi = new ProcessStartInfo(_shell)
            {
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = _work,
            };
            foreach (var a in new[] { "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", Path.Combine(Script, "installTswap.ps1") })
                psi.ArgumentList.Add(a);
            List<string> path = [Path.GetDirectoryName(_shell)!, Environment.SystemDirectory];
            if (extra is not null)
                path.Add(extra);
            psi.Environment["PATH"] = string.Join(';', path);
            psi.Environment["USERPROFILE"] = Profile;
            using var p = Process.Start(psi)!;
            var stderr = p.StandardError.ReadToEndAsync();
            var stdout = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return (p.ExitCode, stdout, stderr.Result);
        }

        private static string? FindOnPath(string name) =>
            (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
                .Select(dir => Path.Combine(dir.Trim('"'), name))
                .FirstOrDefault(File.Exists);

        public void Dispose()
        {
            if (Directory.Exists(_root))
                Directory.Delete(_root, recursive: true);
        }
    }

    // ── Brief T67 (#465): the bash scripts quote the binary's path for bash ────

    [UnixTheory("no bash")]
    [InlineData("a$(touch <temp>/pwned)x")]
    [InlineData("a`touch <temp>/pwned`x")]
    [InlineData("it's")]
    [InlineData("a\"b")]
    [InlineData("a\\b")]
    [InlineData("a!b")]
    [InlineData("$HOME")]
    [InlineData("a\nb")]
    [InlineData("Bj\u00f6rn")]
    public void BashWord_TakesThePathLiterally(string name)
    {
        var temp = Path.Combine(Path.GetTempPath(), $"tswap-bashword-{Guid.NewGuid():N}");
        Directory.CreateDirectory(temp);
        try
        {
            var path = $"{temp}/{name.Replace("<temp>", temp)}/tswap";
            foreach (var script in new[] { InstallScript.GetBashScript(path), InstallScript.GetMacOSScript(path) })
            {
                var start = script.IndexOf("BINARY=", StringComparison.Ordinal);
                Assert.True(start >= 0, "no BINARY= line");
                var end = script.IndexOf("\n\n", start, StringComparison.Ordinal);
                var assignment = script[start..end];

                var (exit, stdout, stderr) = BashOut(["-c", assignment + "\nprintf '%s' \"$BINARY\""], "");

                Assert.True(exit == 0, stderr);
                Assert.Equal(path, stdout);
                Assert.False(File.Exists(Path.Combine(temp, "pwned")), "the path ran a command");
            }
        }
        finally
        {
            Directory.Delete(temp, recursive: true);
        }
    }

    [Fact]
    public void BashWord_APlainPath_KeepsTodaysForm()
    {
        Assert.Contains("BINARY=\"/home/u/tswap\"", InstallScript.GetBashScript("/home/u/tswap").Split('\n'));
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    /// <summary>The pgrep -f pattern the Linux script uses for a running broker or agent.</summary>
    private static string PgrepPattern(string script, string kind)
    {
        var m = System.Text.RegularExpressions.Regex.Match(script, $"pgrep [^\\n]*-f '([^']*{kind} serve)'");
        Assert.True(m.Success, $"no pgrep for {kind}");
        return m.Groups[1].Value;
    }

    /// <summary>The script's shared prelude: cleanup trap and install_binary, as generated.</summary>
    internal static string Prelude(string script)
    {
        var start = script.IndexOf("# Temporary files of this run", StringComparison.Ordinal);
        Assert.True(start >= 0, "no prelude");
        var function = script.IndexOf("install_binary() {", start, StringComparison.Ordinal);
        var end = script.IndexOf("\n}", function, StringComparison.Ordinal);
        return script[start..(end + 2)];
    }

    internal static string FunctionText(string script, string name)
    {
        var start = script.IndexOf(name + "() {", StringComparison.Ordinal);
        Assert.True(start >= 0, $"no function {name} in the script");
        var end = script.IndexOf("\n}", start, StringComparison.Ordinal);
        return script[start..(end + 2)];
    }

    /// <summary><see cref="Bash"/>, also returning stdout (brief T67).</summary>
    private static (int Exit, string Out, string Error) BashOut(string[] args, string stdin)
    {
        var psi = new ProcessStartInfo("bash")
        {
            UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (var a in args)
            psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        p.StandardInput.Write(stdin);
        p.StandardInput.Close();
        var error = p.StandardError.ReadToEndAsync();
        var output = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, output, error.Result);
    }

    private static (int Exit, string Error) Bash(string[] args, string stdin)
    {
        var psi = new ProcessStartInfo("bash") { UseShellExecute = false, RedirectStandardInput = true, RedirectStandardError = true };
        foreach (var a in args)
            psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        p.StandardInput.Write(stdin);
        p.StandardInput.Close();
        var error = p.StandardError.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, error);
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "TokenSwap.slnx")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("repo root not found");
    }
}
