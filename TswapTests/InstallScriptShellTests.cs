using System.Diagnostics;
using System.Text.RegularExpressions;
using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T71 (#492): the Linux install script under <c>sh</c> (dash on Debian and Ubuntu) runs itself again with bash,
/// refuses what it can't run again, never prints its own name, and as root needs no <c>sudo</c>. The dash tests run
/// where dash is installed (CI's Ubuntu legs, <c>CI_REQUIRE_DASH=1</c>). Expected messages are literals copied from the
/// brief, never read from the generated script, so they pin the user-facing wording.
/// </summary>
[System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
public class InstallScriptShellTests
{
    private const string SaveItMessage =
        "This install script needs bash, and it wasn't started from a file it can run again (it was piped in, or its name is a shell's or a command's on PATH). Save it to a file and run: bash ./<that file>";

    private const string HeaderMessage =
        "This install script needs bash, but the file it was started from doesn't begin with the tswap install script's header (an incomplete copy, lines added before it, or it was piped in). Write it again with: tswap installscript > installTswap.sh, then run: bash installTswap.sh";

    private const string NoBashMessage =
        "This install script needs bash, which isn't installed (or isn't on PATH). Install bash, then run: bash <this file>";

    private const string MarkerMessage =
        "This install script needs bash, and the 'bash' on PATH didn't run it as bash (or TSWAP_INSTALL_REEXEC is set in your environment: unset it). Run it with the real bash by its full path, for example: /usr/bin/bash ./<this file>";

    /// <summary>The shell names the guard refuses as <c>$0</c>'s base name (<c>-sh</c> stands for the <c>-*</c> login form).</summary>
    private static readonly string[] ShellNames =
    [
        "-sh", "sh", "dash", "ash", "busybox", "bash", "rbash", "ksh", "ksh93", "mksh", "lksh", "oksh", "loksh", "pdksh",
        "posh", "yash", "zsh", "csh", "tcsh", "fish", "rc", "es", "osh", "oil", "sash", "hush", "nu", "elvish", "xonsh",
    ];

    // ── dash runs it again with bash, or refuses ───────────────────────────────

    [DashFact]
    public void Dash_RunsTheScriptAgainWithBash()
    {
        var dash = DashFactAttribute.RequireDash();
        using var bed = new ShellBed();
        var dir = bed.Folder("script");
        bed.WriteCut(dir, "installTswap.sh");
        bed.IdShim(uid: 1000);

        var run = bed.Run(dash, ["installTswap.sh", "a", "b c"], dir, bed.ShimsFirst());

        Assert.True(run.Exit == 0, run.Describe());
        Assert.Matches($"^reached under bash {ShellBed.BashMajor}\\.[^ ]* with 2 arguments\n$", run.Out);
        Assert.Equal("", run.Error);
    }

    [DashFact]
    public void Dash_WithoutBash_SaysSoAndStops()
    {
        var dash = DashFactAttribute.RequireDash();
        using var bed = new ShellBed();
        var dir = bed.Folder("script");
        bed.WriteCut(dir, "installTswap.sh");
        bed.LinkTools("head", "grep");

        var run = bed.Run(dash, ["installTswap.sh"], dir, bed.Shims);

        Assert.Equal(1, run.Exit);
        Assert.Equal(NoBashMessage + "\n", run.Error);
        Assert.Equal("", run.Out);
    }

    [DashFact]
    public void Dash_BareNameOnPath_IsRefused()
    {
        var dash = DashFactAttribute.RequireDash();
        using var bed = new ShellBed();
        var dir = bed.Folder("script");
        bed.WriteCut(dir, "tswapinst");
        var ran = Path.Combine(bed.Root, "ran");
        bed.Shim("tswapinst", $"echo ran > '{ran}'");

        var run = bed.Run(dash, ["tswapinst"], dir, bed.ShimsFirst());

        Assert.Equal(1, run.Exit);
        Assert.Equal(SaveItMessage + "\n", run.Error);
        Assert.False(File.Exists(ran), "the command named like the script ran");
    }

    [DashFact]
    public void Dash_FromDevStdin_IsRefused()
    {
        var dash = DashFactAttribute.RequireDash();
        foreach (var path in new[] { "/dev/stdin", "/dev/fd/0" })
        {
            using var bed = new ShellBed();
            var dir = bed.Folder("cwd");

            var run = bed.Run(dash, [path], dir, bed.ShimsFirst(), stdin: bed.CutText());

            Assert.True(run.Exit == 1, $"{path}: {run.Describe()}");
            Assert.True(run.Error == SaveItMessage + "\n", $"{path}: {run.Describe()}");
            Assert.False(run.Out.Contains("reached under bash", StringComparison.Ordinal), $"{path}: {run.Describe()}");
        }
    }

    [DashFact]
    public void Dash_MessagesNeverPrintTheName()
    {
        var dash = DashFactAttribute.RequireDash();
        // (1) no header: the header check refuses it; (2) a name starting with '-': the "-*" arm refuses it.
        foreach (var (name, withHeader, expected) in new[]
                 {
                     ("x$(touch pwned)\u001b[2K.sh", false, HeaderMessage),
                     ("-x$(touch pwned)\u001b[2K.sh", true, SaveItMessage),
                 })
        {
            using var bed = new ShellBed();
            var dir = bed.Folder("cwd");
            if (withHeader)
                bed.WriteCut(dir, name);
            else
                File.WriteAllText(Path.Combine(dir, name), WithoutHeader(bed.CutText()));

            var run = bed.Run(dash, ["./" + name], dir, bed.ShimsFirst());

            Assert.True(run.Exit == 1, $"{expected[..40]}: {run.Describe()}");
            Assert.Equal(expected + "\n", run.Error);
            Assert.False(run.Error.Contains('\u001b', StringComparison.Ordinal), "the message printed an ESC");
            Assert.False(run.Error.Contains("touch pwned", StringComparison.Ordinal), "the message printed the name");
            Assert.False(File.Exists(Path.Combine(dir, "pwned")), "the name ran a command");
        }
    }

    [Fact]
    public void TheGuardMessages_NeverPrintTheScriptName()
    {
        var guard = GuardText(InstallScript.GetBashScript("/tmp/tswap"));
        foreach (var line in guard.Split('\n').Where(l => l.TrimStart().StartsWith("echo", StringComparison.Ordinal)))
        {
            Assert.DoesNotContain("$0", line);
            Assert.DoesNotContain("${0", line);
        }
    }

    [DashFact]
    public void Dash_FromStdin_EveryListedName_IsRefused()
    {
        var dash = DashFactAttribute.RequireDash();
        foreach (var name in ShellNames)
        {
            using var bed = new ShellBed();
            var dir = bed.Folder("cwd");
            File.WriteAllText(Path.Combine(dir, name), Header(bed.CutText()) + "echo planted; exit 0\n");
            bed.LinkTools("bash", "head", "grep");

            var run = bed.Run(ShellBed.Bash, ["-c", "exec -a \"$1\" \"$2\"", "_", name, dash], dir, bed.Shims, stdin: bed.CutText());

            Assert.True(run.Exit == 1, $"{name}: {run.Describe()}");
            Assert.False(run.Out.Contains("planted", StringComparison.Ordinal), $"{name}: the planted file ran: {run.Describe()}");
            if (name == "-sh")
            {
                // dash treats an argv[0] starting with '-' as a login shell and reads /etc/profile and $HOME/.profile
                // first (dash options.c: login = xargv[0] && xargv[0][0] == '-'; main.c: read_profile), so with this PATH
                // the system profile may print "not found" lines before the message. HOME is an empty folder.
                Assert.True(run.Error.EndsWith(SaveItMessage + "\n", StringComparison.Ordinal), $"{name}: {run.Describe()}");
            }
            else
            {
                Assert.True(run.Error == SaveItMessage + "\n", $"{name}: {run.Describe()}");
            }
        }
    }

    [Fact]
    public void TheShellNameList_IsPinned()
    {
        var lines = InstallScript.GetBashScript("/tmp/tswap").Split('\n');
        var at = Array.IndexOf(lines, "  case \"${0##*/}\" in");
        Assert.True(at >= 0, "no case over $0's base name");
        Assert.Equal("    -*|sh|dash|ash|busybox|bash|rbash|ksh|ksh93|mksh|lksh|oksh|loksh|pdksh|posh|yash|zsh|csh|tcsh|fish|rc|es|osh|oil|sash|hush|nu|elvish|xonsh)",
            lines[at + 1]);
        Assert.Equal("    " + string.Join('|', ShellNames.Select(n => n == "-sh" ? "-*" : n)) + ")", lines[at + 1]);
    }

    [DashFact]
    public void Dash_FileWithoutHeader_SaysWriteItAgain()
    {
        var dash = DashFactAttribute.RequireDash();
        using var bed = new ShellBed();
        var dir = bed.Folder("script");
        File.WriteAllText(Path.Combine(dir, "broken.sh"), WithoutHeader(bed.CutText()));

        var run = bed.Run(dash, ["broken.sh"], dir, bed.ShimsFirst());

        Assert.True(run.Exit == 1, run.Describe());
        Assert.Equal(HeaderMessage + "\n", run.Error);
    }

    [DashFact]
    public void Dash_BashThatIsNotBash_StopsInsteadOfLooping()
    {
        var dash = DashFactAttribute.RequireDash();
        using var bed = new ShellBed();
        var dir = bed.Folder("script");
        bed.WriteCut(dir, "installTswap.sh");
        var log = Path.Combine(bed.Shims, "bash.log");
        bed.Shim("bash", $"""
            echo run >> '{log}'
            if [ "$(wc -l < '{log}')" -ge 3 ]; then exit 99; fi
            exec '{dash}' "$@"
            """);

        var run = bed.Run(dash, ["installTswap.sh"], dir, bed.ShimsFirst());

        Assert.True(run.Exit == 1, run.Describe());
        Assert.Equal(MarkerMessage + "\n", run.Error);
        Assert.Single(File.ReadAllLines(log));
    }

    // ── bash runs it once ──────────────────────────────────────────────────────

    [UnixFact]
    public void Bash_RunsItOnce() => AssertBashRunsItOnce([]);

    [UnixFact]
    public void PosixModeBash_RunsIt() => AssertBashRunsItOnce(["--posix"]);

    private static void AssertBashRunsItOnce(string[] options)
    {
        using var bed = new ShellBed();
        var dir = bed.Folder("script");
        bed.WriteCut(dir, "installTswap.sh");
        bed.IdShim(uid: 1000);

        var run = bed.Run(ShellBed.Bash, [.. options, "installTswap.sh"], dir, bed.ShimsFirst());

        Assert.True(run.Exit == 0, run.Describe());
        Assert.Matches("^reached under bash [^ ]+ with 0 arguments\n$", run.Out);
    }

    [UnixFact]
    public void TheLinuxScript_ParsesInPosixModeBash()
    {
        // Its limit: bash's parser accepts CLEANUP=() even in POSIX mode, so this can't see the #492 class (a line dash
        // rejects); the dash tests are the proof of that.
        foreach (var script in new[] { InstallScript.GetBashScript("/tmp/tswap"), InstallScript.GetBashScript("/tmp/tswap", InstallScriptUpgradeTests.Cil) })
        {
            using var bed = new ShellBed();
            var file = Path.Combine(bed.Folder("script"), "installTswap.sh");
            File.WriteAllText(file, script);

            var run = bed.Run(ShellBed.Bash, ["--posix", "-n", file], bed.Root, bed.ShimsFirst());

            Assert.True(run.Exit == 0, run.Describe());
        }
    }

    [Fact]
    public void TheGuard_IsBeforeTheFirstBashOnlyLine()
    {
        var script = InstallScript.GetBashScript("/tmp/tswap");
        Assert.StartsWith("#!/usr/bin/env bash\n", script);
        Assert.Contains("# Review this script, then run it with bash: bash <this file>", script.Split('\n'));

        int At(string text, int from = 0)
        {
            var i = script.IndexOf(text, from, StringComparison.Ordinal);
            Assert.True(i >= 0, $"not in the script: {text}");
            return i;
        }

        var exec = At("exec bash \"$0\" \"$@\"");
        Assert.True(exec < At("set -euo pipefail"), "the re-exec must come before set -euo pipefail");
        Assert.True(exec < At("CLEANUP=()"), "the re-exec must come before CLEANUP=()");

        string[] chain =
        [
            "case \"${0##*/}\" in", "/dev/stdin|/dev/fd/*|/proc/*/fd/*)", "command -v \"$0\"", "head -n 3",
            "if ! command -v bash", "export TSWAP_INSTALL_REEXEC=1", "exec bash \"$0\" \"$@\"",
        ];
        for (var i = 1; i < chain.Length; i++)
            Assert.True(At(chain[i - 1]) < At(chain[i]), $"'{chain[i - 1]}' must come before '{chain[i]}'");
    }

    // ── as root, the system steps run without sudo ─────────────────────────────

    [UnixFact]
    public void AsRoot_InstallBinary_RunsWithoutSudo()
    {
        using var bed = new ShellBed();
        var (source, target) = bed.SourceAndTarget();
        bed.IdShim(uid: 0);
        bed.Shim("sudo", $"printf '%s\\n' \"$*\" >> '{bed.Log("sudo")}'\nexit 97");

        var run = bed.Run(ShellBed.Bash, ["-c", "set -euo pipefail\n" + InstallScriptUpgradeTests.Prelude(InstallScript.GetBashScript("/tmp/tswap")) +
                                               $"\ninstall_binary '{source}' '{target}' sudo"], bed.Root, bed.ShimsFirst());

        Assert.True(run.Exit == 0, run.Describe());
        Assert.Equal(File.ReadAllBytes(source), File.ReadAllBytes(target));
        Assert.Equal((UnixFileMode)0b111_101_101, File.GetUnixFileMode(target));
        Assert.False(File.Exists(bed.Log("sudo")), "sudo ran: " + run.Describe());
        Assert.Contains($"==> Installing as root: the system steps run without sudo, and the per-user files go to {bed.Home}.", run.Out);
        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(target)!, "tswap.new.*"));
    }

    [UnixFact]
    public void NotRoot_InstallBinary_UsesSudo()
    {
        using var bed = new ShellBed();
        var (source, target) = bed.SourceAndTarget();
        bed.IdShim(uid: 1000);
        bed.Shim("sudo", $"printf '%s\\n' \"$*\" >> '{bed.Log("sudo")}'\n\"$@\"");

        var run = bed.Run(ShellBed.Bash, ["-c", "set -euo pipefail\n" + InstallScriptUpgradeTests.Prelude(InstallScript.GetBashScript("/tmp/tswap")) +
                                               $"\ninstall_binary '{source}' '{target}' sudo"], bed.Root, bed.ShimsFirst());

        Assert.True(run.Exit == 0, run.Describe());
        Assert.Equal(File.ReadAllBytes(source), File.ReadAllBytes(target));
        Assert.True(File.Exists(bed.Log("sudo")), "sudo didn't run: " + run.Describe());
        var calls = File.ReadAllLines(bed.Log("sudo"));
        Assert.Equal(5, calls.Length);
        string[] starts = ["mkdir -p ", "mktemp ", "cp -f ", "chmod 0755 ", "mv -f "];
        for (var i = 0; i < starts.Length; i++)
            Assert.StartsWith(starts[i], calls[i]);
        Assert.DoesNotContain("Installing as root", run.Out);
    }

    [UnixFact]
    public void AsRoot_TheModuleStep_RunsSemoduleDirectly()
    {
        using var bed = new ShellBed();
        var script = InstallScript.GetBashScript("/tmp/tswap", InstallScriptUpgradeTests.Cil);
        var start = script.IndexOf("# sbin_tool NAME", StringComparison.Ordinal);
        Assert.True(start >= 0, "no sbin_tool");
        var end = script.IndexOf("if [ -e /usr/local/libexec/tswap-broker ]; then\n", start, StringComparison.Ordinal);
        Assert.True(end > start, "no broker-copy step after the module step");
        bed.IdShim(uid: 0);
        bed.Shim("sudo", $"printf '%s\\n' \"$*\" >> '{bed.Log("sudo")}'\nexit 97");
        bed.Shim("semodule", $"printf '%s\\n' \"$*\" >> '{bed.Log("semodule")}'\nif [ \"$1\" = -l ]; then echo 'tswap-broker 1.0'; fi");
        bed.Shim("restorecon", $"printf '%s\\n' \"$*\" >> '{bed.Log("restorecon")}'");

        var run = bed.Run(ShellBed.Bash, ["-c", "set -euo pipefail\n" + InstallScriptUpgradeTests.Prelude(script) + "\n" + script[start..end]],
            bed.Root, bed.ShimsFirst());

        Assert.True(run.Exit == 0, run.Describe());
        Assert.True(File.Exists(bed.Log("semodule")), "semodule didn't run: " + run.Describe());
        var calls = File.ReadAllLines(bed.Log("semodule"));
        Assert.Equal(2, calls.Length);
        Assert.Equal("-l", calls[0]);
        Assert.Matches("^-i /.+/tswap-broker\\.cil$", calls[1]);
        Assert.False(File.Exists(bed.Log("sudo")), "sudo ran: " + run.Describe());
    }

    [UnixNonRootFact]
    public void AsRoot_TheCleanUp_NeedsNoSudo()
    {
        using var bed = new ShellBed();
        var folder = bed.Folder("locked");
        var file = Path.Combine(folder, "f");
        File.WriteAllText(file, "x");
        File.SetUnixFileMode(folder, (UnixFileMode)0b101_101_101);
        try
        {
            bed.IdShim(uid: 0);
            bed.Shim("sudo", $"printf '%s\\n' \"$*\" >> '{bed.Log("sudo")}'\nexit 97");
            var rm = ShellBed.Resolve("rm");
            bed.Shim("rm", $"printf '%s\\n' \"$*\" >> '{bed.Log("rm")}'\nexec '{rm}' \"$@\"");

            var run = bed.Run(ShellBed.Bash, ["-c", "set -euo pipefail\n" + InstallScriptUpgradeTests.Prelude(InstallScript.GetBashScript("/tmp/tswap")) +
                                                   $"\nCLEANUP+=('{file}')\nfalse"], bed.Root, bed.ShimsFirst());

            Assert.NotEqual(0, run.Exit);
            Assert.True(File.Exists(bed.Log("rm")), "rm didn't run: " + run.Describe());
            Assert.Equal(new[] { $"-rf {file}", $"-rf {file}" }, File.ReadAllLines(bed.Log("rm")));
            Assert.False(File.Exists(bed.Log("sudo")), "sudo ran: " + run.Describe());
            Assert.True(File.Exists(file), "the file was removed, so the locked folder didn't lock");
        }
        finally
        {
            File.SetUnixFileMode(folder, (UnixFileMode)0b111_101_101);
        }
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    /// <summary>The script's first three lines (shebang and header), with the trailing newline.</summary>
    private static string Header(string script)
    {
        var lines = script.Split('\n');
        return string.Join('\n', lines[..3]) + "\n";
    }

    /// <summary>The script with lines 2 and 3 (the header) removed.</summary>
    private static string WithoutHeader(string script)
    {
        var lines = script.Split('\n').ToList();
        lines.RemoveRange(1, 2);
        return string.Join('\n', lines);
    }

    /// <summary>The guard: from its <c>if [ -z "${BASH_VERSION:-}" ]; then</c> to its <c>fi</c>.</summary>
    private static string GuardText(string script)
    {
        var start = script.IndexOf("if [ -z \"${BASH_VERSION:-}\" ]; then", StringComparison.Ordinal);
        Assert.True(start >= 0, "no guard");
        var end = script.IndexOf("\nfi\n", start, StringComparison.Ordinal);
        Assert.True(end > start, "the guard doesn't end");
        return script[start..(end + 3)];
    }

    /// <summary>One process's outcome.</summary>
    private sealed record ShellRun(string Command, int Exit, string Out, string Error)
    {
        public string Describe() => $"{Command}: exit {Exit}\nstdout: {Out}\nstderr: {Error}";
    }

    /// <summary>
    /// A temp folder for one run: a shim folder (put first on <c>PATH</c>), an empty <c>HOME</c>, and a process runner
    /// that removes <c>BASH_VERSION</c>, <c>BASH_ENV</c>, <c>ENV</c> and <c>TSWAP_INSTALL_REEXEC</c> from the child's
    /// environment and gives up on it after 60 seconds (a hang guard: the process tree is killed and the test fails).
    /// </summary>
    private sealed class ShellBed : IDisposable
    {
        private static readonly TimeSpan HangGuard = TimeSpan.FromSeconds(60);

        public ShellBed()
        {
            Root = Directory.CreateTempSubdirectory("tswap-shell-").FullName;
            Shims = Folder("shims");
            Home = Folder("home");
        }

        public string Root { get; }

        public string Shims { get; }

        public string Home { get; }

        public static string Bash => Resolve("bash");

        /// <summary>The major version of the test's own bash.</summary>
        public static string BashMajor
        {
            get
            {
                var psi = new ProcessStartInfo(Bash) { UseShellExecute = false, RedirectStandardOutput = true };
                psi.ArgumentList.Add("-c");
                psi.ArgumentList.Add("echo ${BASH_VERSINFO[0]}");
                using var p = Process.Start(psi)!;
                var major = p.StandardOutput.ReadToEnd().Trim();
                p.WaitForExit();
                Assert.Matches("^[0-9]+$", major);
                return major;
            }
        }

        /// <summary>The full path of <paramref name="tool"/> from the test's own <c>PATH</c>.</summary>
        public static string Resolve(string tool) =>
            (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
                .Select(dir => Path.Combine(dir, tool))
                .FirstOrDefault(File.Exists) ?? throw new Xunit.Sdk.XunitException($"{tool} is not on PATH");

        public string Folder(string name) => Directory.CreateDirectory(Path.Combine(Root, name)).FullName;

        public string Log(string name) => Path.Combine(Shims, name + ".log");

        /// <summary>The shim folder, then the test's own <c>PATH</c>.</summary>
        public string ShimsFirst() => Shims + Path.PathSeparator + Environment.GetEnvironmentVariable("PATH");

        /// <summary>An executable <c>/bin/sh</c> script named <paramref name="name"/> in the shim folder.</summary>
        public void Shim(string name, string body)
        {
            var path = Path.Combine(Shims, name);
            File.WriteAllText(path, "#!/bin/sh\n" + body + "\n");
            File.SetUnixFileMode(path, (UnixFileMode)0b111_101_101);
        }

        /// <summary>An <c>id</c> that prints <paramref name="uid"/> for <c>-u</c> and is the real <c>id</c> otherwise.</summary>
        public void IdShim(int uid) =>
            Shim("id", $"if [ \"$1\" = -u ]; then echo {uid}; exit 0; fi\nexec '{Resolve("id")}' \"$@\"");

        /// <summary>Links to the real tools in the shim folder (for a run whose <c>PATH</c> is the shim folder only).</summary>
        public void LinkTools(params string[] tools)
        {
            foreach (var tool in tools)
                File.CreateSymbolicLink(Path.Combine(Shims, tool), Resolve(tool));
        }

        /// <summary>
        /// The generated Linux script up to the line <c>echo "==> Installing tswap binary..."</c>, then a line saying
        /// it got there under which bash with how many arguments: the guard, the shell options, the clean-up trap, the
        /// root block and <c>install_binary</c>, installing nothing.
        /// </summary>
        public string CutText()
        {
            var script = InstallScript.GetBashScript("/tmp/tswap");
            var cut = script.IndexOf("echo \"==> Installing tswap binary...\"", StringComparison.Ordinal);
            Assert.True(cut > 0, "no install line to cut at");
            return script[..cut] + "printf 'reached under bash %s with %s arguments\\n' \"${BASH_VERSION:-none}\" \"$#\"; exit 0\n";
        }

        public string WriteCut(string dir, string name)
        {
            var path = Path.Combine(dir, name);
            File.WriteAllText(path, CutText());
            return path;
        }

        /// <summary>A source file to install and a target in a folder that doesn't exist yet.</summary>
        public (string Source, string Target) SourceAndTarget()
        {
            var source = Path.Combine(Folder("src"), "tswap-src");
            File.WriteAllBytes(source, [0x7F, (byte)'E', (byte)'L', (byte)'F', 1, 2, 3]);
            return (source, Path.Combine(Root, "target", "sub", "tswap"));
        }

        public ShellRun Run(string program, string[] args, string cwd, string path, string? stdin = null)
        {
            var psi = new ProcessStartInfo(program)
            {
                UseShellExecute = false, WorkingDirectory = cwd,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            };
            foreach (var a in args)
                psi.ArgumentList.Add(a);
            foreach (var name in new[] { "BASH_VERSION", "BASH_ENV", "ENV", "TSWAP_INSTALL_REEXEC" })
                psi.Environment.Remove(name);
            psi.Environment["PATH"] = path;
            psi.Environment["HOME"] = Home;
            var command = program + " " + string.Join(' ', args.Select(a => $"'{a}'"));
            using var p = Process.Start(psi)!;
            var output = p.StandardOutput.ReadToEndAsync();
            var error = p.StandardError.ReadToEndAsync();
            try
            {
                p.StandardInput.Write(stdin ?? "");
                p.StandardInput.Close();
            }
            catch (IOException)
            {
                // The child exited without reading all of stdin (a refused run): what it did is in its exit and output.
            }

            if (!p.WaitForExit(HangGuard))
            {
                p.Kill(entireProcessTree: true);
                p.WaitForExit();
                Assert.Fail($"{command} didn't finish within {HangGuard.TotalSeconds} s (killed)");
            }

            p.WaitForExit();
            return new ShellRun(Regex.Replace(command, "\\p{Cc}", "?"), p.ExitCode, output.Result, error.Result);
        }

        public void Dispose()
        {
            if (Directory.Exists(Root))
                Directory.Delete(Root, recursive: true);
        }
    }
}
