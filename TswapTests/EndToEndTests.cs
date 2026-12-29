using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TswapCore;
using Xunit;
using Xunit.Abstractions;
using static TswapTests.TextCount;

namespace TswapTests;

/// <summary>
/// End-to-end smoke tests that exercise the real tswap binary as a subprocess,
/// using TSWAP_TEST_KEY to bypass YubiKey hardware. Only scenarios that genuinely
/// need a real process live here: subprocess spawning via `run`, PTY behaviour
/// (redaction, Ctrl+C), Environment.ProcessPath (installscript), and composition-root
/// env-var handling. Everything else runs in-process in <see cref="CommandTests"/>.
///
/// The binary is built once per run by <see cref="TswapBinaryFixture"/> (or supplied
/// via TSWAP_E2E_BINARY, e.g. a NativeAOT publish in CI). Filter with
/// `--filter "Category=E2E"` / `"Category!=E2E"`.
/// </summary>
[Trait("Category", "E2E")]
public class EndToEndTests : IClassFixture<TswapBinaryFixture>, IDisposable
{
    private readonly string _tempDir;
    private readonly string _testKeyHex;
    private readonly string _binaryPath;
    private readonly ITestOutputHelper _output;

    public EndToEndTests(TswapBinaryFixture binary, ITestOutputHelper output)
    {
        _output = output;
        _tempDir = Path.Combine(Path.GetTempPath(), "tswap-prog-test-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);

        // Deterministic 32-byte test key
        _testKeyHex = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        _binaryPath = binary.BinaryPath;
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, true);
    }

    private ProcessStartInfo MakePsi(bool redirectStdin = false)
    {
        var psi = new ProcessStartInfo
        {
            FileName = _binaryPath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = redirectStdin,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        // Brief T48 (A4): tswap reads piped stdin as UTF-8 on every OS, so the test writes UTF-8 (on Windows the
        // default would be the console's code page, which hid the bug).
        if (redirectStdin)
            psi.StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        psi.Environment["TSWAP_TEST_KEY"] = _testKeyHex;
        psi.Environment["TSWAP_TEST_SUDO_BYPASS"] = "1";
        psi.Environment["TSWAP_CONFIG_DIR"] = _tempDir;
        return psi;
    }

    /// <summary>Brief T46 (A13): <see cref="MakePsi(bool)"/> with tswap (and so its child) started in <paramref name="workingDirectory"/>.</summary>
    private ProcessStartInfo MakePsi(DirectoryInfo workingDirectory, bool redirectStdin = false)
    {
        var psi = MakePsi(redirectStdin);
        psi.WorkingDirectory = workingDirectory.FullName;
        return psi;
    }

    /// <summary>Brief T46 (A13): <see cref="RunTswap"/> started in <paramref name="workingDirectory"/>.</summary>
    private (int exitCode, string stdout, string stderr) RunTswapIn(DirectoryInfo workingDirectory, params ReadOnlySpan<string> args)
    {
        var psi = MakePsi(workingDirectory);
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();

        return (process.ExitCode, stdout, stderr);
    }

    private (int exitCode, string stdout, string stderr) RunTswap(params ReadOnlySpan<string> args)
    {
        var psi = MakePsi();
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();

        return (process.ExitCode, stdout, stderr);
    }

    private (int exitCode, string stdout, string stderr) RunTswapWithStdin(string stdin, params ReadOnlySpan<string> args)
    {
        var psi = MakePsi(redirectStdin: true);
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        using var process = Process.Start(psi)!;
        process.StandardInput.Write(stdin);
        process.StandardInput.Close();
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();

        return (process.ExitCode, stdout, stderr);
    }

    // --- Init ---

    /// <summary>
    /// Issue #175: a fresh user with no ~/.config (a new `useradd -m` account, XDG_CONFIG_HOME
    /// unset) must get the vault under ~/.config/tswap — not in a "tswap" folder relative to
    /// wherever init happened to run — and find it again from any other folder.
    /// </summary>
    [LinuxFact("the XDG rule is the Linux path; macOS resolves ApplicationData through the OS, not from $HOME, so a temp HOME isolates nothing and init would touch the real profile; Windows resolves it through the known-folder API, so the fresh-user case can't be set up from the environment there")]
    public void FreshUserWithoutDotConfig_VaultIsUnderHome_AndFoundFromAnotherFolder()
    {
        // Linux only. The XDG rule ($XDG_CONFIG_HOME, else $HOME/.config) is the Linux path:
        // on macOS .NET resolves ApplicationData to ~/Library/Application Support through the
        // OS (NSApplicationSupportDirectory), not from $HOME, so a temp HOME isolates nothing
        // there and init would touch the real profile's vault folder. Windows uses %APPDATA%.

        var home = Path.Combine(_tempDir, "home");
        var initFolder = Path.Combine(_tempDir, "init-here");
        var otherFolder = Path.Combine(_tempDir, "elsewhere");
        foreach (var d in new[] { home, initFolder, otherFolder })
            Directory.CreateDirectory(d);

        (int exit, string stdout, string stderr) RunIn(string folder, params ReadOnlySpan<string> args)
        {
            var psi = MakePsi();
            psi.Environment.Remove("TSWAP_CONFIG_DIR");
            psi.Environment.Remove("XDG_CONFIG_HOME");
            psi.Environment.Remove("SUDO_USER");
            psi.Environment["HOME"] = home;
            psi.WorkingDirectory = folder;
            foreach (var arg in args)
                psi.ArgumentList.Add(arg);
            using var process = Process.Start(psi)!;
            var stdout = process.StandardOutput.ReadToEnd();
            var stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();
            return (process.ExitCode, stdout, stderr);
        }

        var init = RunIn(initFolder, "init", "--yubikey", "--no-recovery");
        Assert.True(init.exit == 0, $"init failed: {init.stdout}{init.stderr}");

        Assert.True(File.Exists(Path.Combine(home, ".config", "tswap", "config.json")),
            "the vault config belongs under $HOME/.config/tswap");
        Assert.False(Directory.Exists(Path.Combine(initFolder, "tswap")),
            "nothing may be written relative to the folder init ran in");

        var names = RunIn(otherFolder, "names");
        Assert.True(names.exit == 0, $"names from another folder failed: {names.stdout}{names.stderr}");
        Assert.DoesNotContain("Not initialised", names.stdout + names.stderr);
    }

    /// <summary>
    /// X25519 (SlotKeyPair, the .NET 11 BCL's X25519DiffieHellman) inside the published binary,
    /// which CI runs as NativeAOT: <c>init</c> wraps the vault key to a fresh recovery keypair
    /// (generate, import, derive), and <c>recover --yubikey</c> unwraps it again with the recovery
    /// key init wrote to <c>--recovery-key-out</c>.
    /// </summary>
    [Fact]
    public void InitKeyring_ThenRecoverWithTheRecoveryKey_TheSecretReadsBack()
    {
        // init --keyring is gone on main (every vault is a keyring now), and since #253 an init whose stdout is not a
        // terminal writes the recovery key to --recovery-key-out instead of printing it.
        // The key file must be outside the config folder (init refuses one inside it).
        var keyFile = _tempDir + "-recovery.key";
        string recoveryKey;
        try
        {
            var init = RunTswapWithStdin("", "init", "--yubikey", "--no-password", "--recovery-key-out", keyFile);
            Assert.True(init.exitCode == 0, $"init --yubikey --recovery-key-out failed: {init.stdout}{init.stderr}");
            Assert.True(File.Exists(keyFile), $"init wrote no recovery key file: {init.stdout}{init.stderr}");
            recoveryKey = File.ReadAllText(keyFile).TrimEnd('\n', '\r');
        }
        finally
        {
            File.Delete(keyFile);
        }
        var recoveryKeyBytes = Convert.FromBase64String(recoveryKey);
        Assert.Equal(32, recoveryKeyBytes.Length);
        // Stored in RFC 7748 §5-clamped form, as v0.1.0 stored it (SlotKeyPair.Generate). Checked
        // here too because this runs on every CI OS; the unit test cannot fail on Linux, where
        // OpenSSL already clamps at key generation.
        Assert.Equal(0, recoveryKeyBytes[0] & 0x07);
        Assert.Equal(0, recoveryKeyBytes[31] & 0x80);
        Assert.Equal(0x40, recoveryKeyBytes[31] & 0x40);

        var ingest = RunTswapWithStdin("e2e-recovered-value", "ingest", "e2e-secret");
        Assert.True(ingest.exitCode == 0, $"ingest failed: {ingest.stdout}{ingest.stderr}");

        var recover = RunTswapWithStdin(recoveryKey + "\n\n\n", "recover", "--yubikey");
        Assert.True(recover.exitCode == 0, $"recover failed: {recover.stdout}{recover.stderr}");
        // ASCII part of "✓ Recovered: ... now opens this vault as its own slot": redirected stdout
        // on Windows is not UTF-8, so the check mark itself does not survive there (CI, #216).
        Assert.True(recover.stdout.Contains("now opens this vault as its own slot", StringComparison.Ordinal),
            $"recover did not report the new slot: {recover.stdout}{recover.stderr}");

        var get = RunTswap("get", "e2e-secret");
        Assert.True(get.exitCode == 0, $"get failed: {get.stdout}{get.stderr}");
        Assert.Contains("e2e-recovered-value", get.stdout);
    }

    // --- Create ---

    // --- Names ---

    // --- Ingest ---

    // --- Burn ---

    // --- Burned ---

    // --- Prompt ---

    // --- Version ---

    /// <summary>
    /// Brief T18 lines 1 and 2 on the real binary: one line, <c>tswap &lt;csproj Version&gt;-pre-&lt;HEAD&gt;</c> (a development
    /// build, see <see cref="VersionCommandTests.ExpectedVersion"/>), nothing on stderr,
    /// exit 0, with no test key, no config folder override and an empty, unwritable HOME that stays empty.
    /// </summary>
    [Theory]
    [InlineData("--version")]
    [InlineData("version")]
    public void Version_PrintsOneLine_AndTouchesNoFiles(string form)
    {
        var home = Path.Combine(_tempDir, "home");
        Directory.CreateDirectory(home);
        var psi = MakePsi();
        psi.Environment.Remove("TSWAP_TEST_KEY");
        psi.Environment.Remove("TSWAP_TEST_SUDO_BYPASS");
        psi.Environment.Remove("TSWAP_CONFIG_DIR");
        psi.Environment.Remove("XDG_CONFIG_HOME");
        psi.Environment["HOME"] = home;
        psi.ArgumentList.Add(form);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(home, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            using var process = Process.Start(psi)!;
            var stdout = process.StandardOutput.ReadToEnd();
            var stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();

            Assert.Equal(0, process.ExitCode);
            var line = stdout.TrimEnd('\r', '\n');
            Assert.Equal(line + Environment.NewLine, stdout);
            Assert.Equal($"tswap {VersionCommandTests.ExpectedVersion()}", line); // a Debug publish: a development build
            Assert.Equal("", stderr);
            Assert.Empty(Directory.EnumerateFileSystemEntries(home));
        }
        finally
        {
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(home, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    // --- InstallScript ---

    /// <summary>
    /// Brief T72b (#171): <c>extract --dry-run --json</c> through the binary, over a folder of the reasons a value is left
    /// in place, a pair name, a capability URL and a JSON file. No planted value reaches stdout or stderr.
    /// </summary>
    [Fact]
    public void Extract_DryRun_ThroughTheBinary()
    {
        var dir = Directory.CreateTempSubdirectory("tswap-e2e-extract-");
        try
        {
            File.WriteAllText(Path.Combine(dir.FullName, "app.yaml"),
                "password: e2e-keyline-Q7\ntoken: &a e2e-anchored-Q7\nsecret: |\n  e2e-literal-Q7\nflow: {pwd: e2e-flow-Q7}\n" +
                "env:\n  - name: DB_PASSWORD\n    value: e2e-pair-Q7\nalerts: https://ntfy.sh/e2e-topic-Q7\n");
            File.WriteAllText(Path.Combine(dir.FullName, "b.json"), "{\"api_key\": \"e2e-json-Q7\"}");
            // Brief B3a (setup only): a dry run opens the vault's metadata, so the test's config folder gets a vault first.
            if (!Environment.IsPrivilegedProcess)
                RunTswap("init", "--yubikey", "--no-recovery");
            var (exit, stdout, stderr) = RunTswapIn(dir, "extract", "--dry-run", "--json", ".");
            if (Environment.IsPrivilegedProcess)
            {
                Assert.Equal(1, exit);
                Assert.Contains("extract runs as the vault user, without sudo or elevation", stderr);
                return;
            }
            Assert.True(exit == 3, $"exit {exit}: {stderr}");
            var report = System.Text.Json.JsonDocument.Parse(stdout).RootElement;
            var items = report.GetProperty("items").EnumerateArray()
                .Select(i => (i.GetProperty("keyPath").GetString(), i.GetProperty("action").GetString(),
                    i.TryGetProperty("reason", out var r) ? r.GetString() : null)).ToList();
            Assert.Contains(("password", "converted", null), items);
            Assert.Contains(("token", "left-in-place", "position"), items);
            Assert.Contains(("secret", "left-in-place", "block"), items);
            Assert.Contains(("flow.pwd", "left-in-place", "flow"), items);
            Assert.Contains(("env[0].value", "converted", null), items);
            Assert.Contains(("alerts", "converted", null), items);
            Assert.Contains(("api_key", "converted", null), items);
            var rules = report.GetProperty("operatorRules").GetString();
            if (OperatingSystem.IsWindows())
                Assert.Equal("unsupported", rules);
            else if (OperatingSystem.IsMacOS())
                Assert.Equal("none", rules);
            else
            {
                Assert.True(rules is "none" or "unverified", rules);
                if (rules == "unverified")
                    Assert.Contains(report.GetProperty("operatorRulesReason").GetString(), new[]
                    {
                        TswapCore.Extract.NamespaceProbe.KernelReason, TswapCore.Extract.NamespaceProbe.UserReason,
                        TswapCore.Extract.NamespaceProbe.MountReason, TswapCore.Extract.NamespaceProbe.CatchAllReason,
                    });
            }
            Assert.DoesNotContain("-Q7", stdout + stderr);

            // Brief B5g (#557), item 0: with -v, stdout is still one JSON document (the [TEST MODE] line goes to stderr),
            // and the explanations hold no value.
            var (vExit, vStdout, vStderr) = RunTswapIn(dir, "-v", "extract", "--dry-run", "--json", ".");
            Assert.True(vExit == 3, $"exit {vExit}: {vStderr}");
            var verbose = System.Text.Json.JsonDocument.Parse(vStdout).RootElement;
            Assert.True(verbose.GetProperty("items").EnumerateArray().All(i => i.TryGetProperty("why", out _)), "an item without its why");
            Assert.Contains("[TEST MODE]", vStderr);
            Assert.DoesNotContain("-Q7", vStdout + vStderr);
        }
        finally
        {
            dir.Delete(true);
        }
    }

    /// <summary>
    /// Tests invoke the compiled apphost binary directly, so Environment.ProcessPath is
    /// the binary itself and installscript succeeds and embeds the actual binary path.
    /// </summary>
    [Fact]
    public void InstallScript_OutputsScript()
    {
        var (exit, stdout, _) = RunTswap("installscript");

        Assert.Equal(0, exit);
        if (OperatingSystem.IsWindows())
        {
            // PowerShell: no shebang, has ErrorActionPreference
            Assert.Contains("ErrorActionPreference", stdout);
            Assert.Contains("tswap.exe", stdout);
        }
        else
        {
            // Bash: starts with shebang
            Assert.StartsWith("#!/usr/bin/env bash", stdout.TrimStart());
            Assert.Contains("tswap", stdout);
        }
    }

    [Fact]
    public void InstallScript_EmbedsBinaryPath()
    {
        var (exit, stdout, _) = RunTswap("installscript");

        Assert.Equal(0, exit);
        // The script must embed a non-empty binary path (not the placeholder)
        Assert.DoesNotContain("TSWAP_BINARY_PATH_PLACEHOLDER", stdout);
        // The embedded path must reference tswap
        Assert.Contains("tswap", stdout);
    }

    [Fact]
    public void InstallScript_InstallsSkillMd()
    {
        var (exit, stdout, _) = RunTswap("installscript");

        Assert.Equal(0, exit);
        Assert.Contains("SKILL.md", stdout);
        Assert.Contains(".agents/skills/tswap", stdout.Replace('\\', '/'));
    }

    [Fact]
    public void InstallScript_CreatesClaudeSymlink()
    {
        var (exit, stdout, _) = RunTswap("installscript");

        Assert.Equal(0, exit);
        Assert.Contains(".claude/skills", stdout.Replace('\\', '/'));
    }

    // --- Run (token substitution) ---

    [Fact]
    public void Run_SubstitutesToken()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin("hello-world", "ingest", "test-val");

        // A command that ignores its arguments and exits 0 — proving substitution worked.
        // 'true' is POSIX-only; on Windows a PowerShell script file that exits 0 (#105 refuses
        // inline 'cmd /c' / 'pwsh -Command' code, so the Windows child is a script file).
        var noop = Path.Combine(_tempDir, "noop.ps1");
        if (OperatingSystem.IsWindows())
            File.WriteAllText(noop, "exit 0\n");
        var (exit, _, _) = OperatingSystem.IsWindows()
            ? RunTswap("run", "pwsh", "-NoProfile", "-File", noop, "{{test-val}}")
            : RunTswap("run", "true", "{{test-val}}");

        Assert.Equal(0, exit);
    }

    [UnixFact("ls and a /tmp path are POSIX-only")]
    public void Run_SecretRedactedFromErrorOutput()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin("abc123xyz", "ingest", "my-pass");

        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            throw new UnreachableException("[UnixFact] runs this test only on Linux and macOS");

        // ls on a nonexistent path that includes the secret — ls will echo the path in its
        // error message. The test harness redirects stdout, so tswap uses FallbackPty, which
        // merges stderr into stdout when Console.IsOutputRedirected. Redacted text lands on stdout.
        var (exit, stdout, _) = RunTswap("run", "ls", "/tmp/prefix-{{my-pass}}-suffix");

        Assert.NotEqual(0, exit);
        Assert.DoesNotContain("abc123xyz", stdout);
        Assert.Contains("[REDACTED: my-pass]", stdout);
    }

    [UnixFact("POSIX sh/echo only")]
    public void Run_FirstLineOfStdoutNotDropped()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin("s3cr3t", "ingest", "my-secret");

        // Regression test for issue #74: the first line of the child's stdout must not be
        // dropped. Since #105 inline shell code (`sh -c`) is refused, so the child is a
        // script file that prints before / the secret / after; the redactor must catch the
        // raw value (s3cr3t) in the output.
        //
        // Coverage note: the test harness redirects all three streams so tswap always
        // uses FallbackPty, not UnixPty. This test guards the FallbackPty (pipe) path
        // and the shared StreamRedactor logic against future regressions.
        var script = Path.Combine(_tempDir, "print3.sh");
        File.WriteAllText(script, "echo before\necho \"$1\"\necho after\n");
        var (exit, stdout, _) = RunTswap("run", "sh", script, "{{my-secret}}");

        Assert.Equal(0, exit);
        Assert.Contains("before",  stdout);
        Assert.Contains("after",   stdout);
        Assert.DoesNotContain("s3cr3t", stdout);
        Assert.Contains("[REDACTED: my-secret]", stdout);
    }

    /// <summary>
    /// Brief T26: <c>run --env X={{name}}</c> hands the value to a real child in its environment, not in
    /// its argv. The script checks its own <c>/proc/$$/cmdline</c> for <c>$X</c> and prints only
    /// value-free markers: a value in argv would show up masked in the output, not raw.
    /// </summary>
    [LinuxFact("/proc/<pid>/cmdline is Linux's")]
    public void RunEnv_ValueNotInArgv()
    {
        if (!OperatingSystem.IsLinux())
            throw new UnreachableException("[LinuxFact] runs this test only on Linux");
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin("s3cr3t-env-value", "ingest", "my-secret");
        var script = Path.Combine(_tempDir, "argv-check.sh");
        File.WriteAllText(script,
            "if tr '\\0' '\\n' < /proc/$$/cmdline | grep -qF -- \"$X\"; then echo IN-ARGV; else echo NOT-IN-ARGV; fi\n" +
            "echo \"env:${X:+set}\"\n");

        var (exit, stdout, stderr) = RunTswap("run", "--env", "X={{my-secret}}", "--", "sh", script);

        Assert.True(exit == 0, $"exit {exit}: {stdout}{stderr}");
        Assert.Contains("NOT-IN-ARGV", stdout);
        Assert.Contains("env:set", stdout);
        Assert.DoesNotContain("s3cr3t-env-value", stdout + stderr);
    }

    /// <summary>
    /// Issue #105 (owner decision, 2026-10-29): inline shell code is refused, reversing the
    /// compound-command support of #75. The exact #75 scenario,
    ///   tswap run sh -c 'echo before; echo {{my-secret}}; echo after'
    /// must now fail before anything runs and point to a script file. (The redaction and
    /// first-line coverage #75's test also gave lives on in the two
    /// Run_FirstLineOfStdoutNotDropped tests, which use a script file.)
    /// </summary>
    [Fact]
    public void Run_CompoundCommandViaShellDashC_IsRefused()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin("s3cr3t", "ingest", "my-secret");

        var (exit, stdout, stderr) = RunTswap(
            "run", "sh", "-c",
            "echo before; echo {{my-secret}}; echo after");

        Assert.NotEqual(0, exit);
        Assert.DoesNotContain("before", stdout);
        Assert.DoesNotContain("s3cr3t", stdout + stderr);
        Assert.Contains("inline code", stderr);
        Assert.Contains("script file", stderr);
    }

    /// <summary>
    /// End-to-end test for issues #74 and #75 that exercises the real PTY code path
    /// (LinuxPty via forkpty). The test opens its own outer PTY and gives tswap the slave
    /// as its stdin/stdout/stderr via a bash script, so <c>Console.IsOutputRedirected</c>
    /// returns false inside tswap and <c>PtyRunnerFactory.Create()</c> returns <c>LinuxPty</c> — not
    /// FallbackPty. Output is captured from the outer PTY master.
    ///
    /// tswap now execs argv[0] directly (issue #75 fix), so the compound command string
    /// is passed as a literal argument to sh -c with no intermediate shell re-parsing.
    /// </summary>
    [UnixFact]
    public void Run_FirstLineOfStdoutNotDropped_UnixPty()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin("s3cr3t", "ingest", "my-secret");

        // The child is a script file printing before / the secret / after (#105 refuses
        // inline `sh -c` code); tswap execs sh directly with the script and the secret as $1.
        var childScript = Path.Combine(_tempDir, "print3.sh");
        File.WriteAllText(childScript, "echo before\necho \"$1\"\necho after\n");
        var (exitCode, output) = RunTswapUnderOuterPty($"run sh \"{childScript}\" {{{{my-secret}}}}");
        Assert.Equal(0, exitCode);
        Assert.Contains("before",               output);
        Assert.Contains("after",                output);
        Assert.DoesNotContain("s3cr3t",         output);
        Assert.Contains("[REDACTED: my-secret]", output);
    }

    /// <summary>
    /// Runs the tswap binary with <paramref name="tswapArgs"/> (a bash-quoted argument string) under
    /// an outer PTY, so isatty(0/1/2) is true and <c>PtyRunnerFactory.Create()</c> picks
    /// LinuxPty/MacOSPty. Returns tswap's exit code and everything it wrote to the terminal; fails the test
    /// where openpty isn't available (#362). With <paramref name="reply"/>, its text is typed into the terminal
    /// once (and only once) the output contains <c>WhenSeen</c>: input is sent only after a prompt shows.
    /// </summary>
    private (int ExitCode, string Output) RunTswapUnderOuterPty(string tswapArgs, (string WhenSeen, string Type)? reply = null)
    {
        // Open an outer PTY pair. tswap will inherit the slave as its fds so
        // isatty(0/1/2) returns true and PtyRunnerFactory.Create() picks LinuxPty/MacOSPty.
        var nameBuf = new byte[256];
        int masterFd = -1, slaveFd = -1;
        int ptyRet = OpenPty(ref masterFd, ref slaveFd, nameBuf);
        if (ptyRet < 0)
            throw new Exception($"openpty failed (errno {Marshal.GetLastPInvokeError()})");

        var slavePath = Encoding.ASCII.GetString(nameBuf, 0,
            Array.IndexOf(nameBuf, (byte)0) is int z and >= 0 ? z : nameBuf.Length);

        // Write a small bash script. The two `exec` lines:
        //   1. Replace bash's own fds 0/1/2 with the slave PTY (making tswap see a real TTY).
        //   2. Replace bash with the tswap binary so it inherits those slave fds.
        //
        var scriptPath = Path.Combine(_tempDir, "pty_test.sh");
        File.WriteAllText(scriptPath,
            $"#!/bin/bash\n" +
            $"exec <\"{slavePath}\" >\"{slavePath}\" 2>\"{slavePath}\"\n" +
            $"exec \"{_binaryPath}\"" +
            $" {tswapArgs}\n");

        var psi = new ProcessStartInfo { FileName = "bash", UseShellExecute = false, CreateNoWindow = true };
        psi.ArgumentList.Add(scriptPath);
        psi.Environment["TSWAP_TEST_KEY"]            = _testKeyHex;
        psi.Environment["TSWAP_TEST_SUDO_BYPASS"]    = "1";
        psi.Environment["TSWAP_CONFIG_DIR"]          = _tempDir;

        // Read from the outer PTY master until the child has exited and the master is drained (the parent holds a
        // slave fd, so EOF/EIO is not the normal end, #234). poll() with a 500 ms timeout bounds each read attempt so the test can never hang
        // indefinitely if tswap or dotnet stalls; the 60 s deadline kills the child process.
        // try/finally (opened before Process.Start, as in EnrolOnPty.Run) kills and reaps the child, then closes
        // masterFd and slaveFd, on every exit path (a throw from Start or PtyRead included), so the test never leaks
        // a process or a file descriptor.
        const int EINTR  = 4;
        // EAGAIN differs by OS: Linux=11, macOS=35. Retry rather than treating as EIO
        // to match the production UnixPty loop and avoid spurious breaks on O_NONBLOCK fds.
        int eagain = OperatingSystem.IsLinux() ? 11 : 35;
        const short POLLIN_FLAG = 1;
        var sb       = new StringBuilder();
        var buf      = new byte[4096];
        var deadline = DateTime.UtcNow.AddSeconds(60);
        Process? process = null;
        try
        {
            process = Process.Start(psi)!;
            // The parent keeps its copy of the slave open until it is done (#234). On macOS CI the master reported
            // EOF (revents POLLIN|POLLHUP) tens of ms after start, before tswap printed anything; why is not proven
            // (#210 found that a 1 s delay before the child opens the slave does not reproduce it). The master
            // reports a hang-up only when no slave fd is open, so holding one rules out any early EOF; the slave is
            // held only as that anchor (the parent never reads or writes it). The loop therefore ends when the
            // child has exited, after a last drain of the master.
            while (DateTime.UtcNow < deadline)
            {
                var pfd = new TestPollFd { fd = masterFd, events = POLLIN_FLAG };
                int pr = PtyPoll(ref pfd, 1, 500);
                if (pr == 0)
                {
                    if (process.HasExited)
                    {
                        DrainMaster(masterFd, sb, buf); // whatever it wrote after this poll timed out
                        break;
                    }
                    continue; // timeout — check deadline and loop
                }
                if (pr < 0)
                {
                    if (Marshal.GetLastPInvokeError() == EINTR) continue;
                    break; // poll error
                }
                int n = (int)PtyRead(masterFd, buf, (nint)buf.Length);
                if (n > 0)
                {
                    sb.Append(Encoding.UTF8.GetString(buf, 0, n));
                    if (reply is var (whenSeen, type) && sb.ToString().Contains(whenSeen))
                    {
                        var typed = Encoding.UTF8.GetBytes(type);
                        PtyWrite(masterFd, typed, typed.Length);
                        reply = null;
                    }
                    continue;
                }
                if (n == 0) break; // EOF
                var readErrno = Marshal.GetLastPInvokeError();
                if (readErrno == EINTR || readErrno == eagain) continue; // interrupted or O_NONBLOCK: retry
                break; // EIO or other terminal error
            }
            if (!process.WaitForExit(TimeSpan.FromSeconds(5)))
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit();
            }
            return (process.ExitCode, sb.ToString());
        }
        finally
        {
            if (process is not null)
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                    process.WaitForExit(TimeSpan.FromSeconds(10));
                }
                process.Dispose();
            }
            if (masterFd != -1) { PtyClose(masterFd); masterFd = -1; }
            if (slaveFd  != -1) { PtyClose(slaveFd);  slaveFd  = -1; }
        }
    }

    /// <summary>
    /// Brief T16-S3: through a real PTY and the published binary (NativeAOT in CI, so trimming and the
    /// default-interface dispatch of RedactingPty's options overload are exercised), a vault secret the
    /// command never named is masked by its fingerprints.
    /// </summary>
    [UnixFact]
    public void EndToEnd_Run_OtherSecretMasked_RealPty()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin("s3cr3t", "ingest", "my-secret");
        RunTswapWithStdin("other-vault-value-42", "ingest", "other");
        var childScript = Path.Combine(_tempDir, "print-other.sh");
        File.WriteAllText(childScript, "echo \"got $1\"\necho \"log other-vault-value-42 end\"\n");

        var (exitCode, output) = RunTswapUnderOuterPty($"run sh \"{childScript}\" {{{{my-secret}}}}");
        Assert.Equal(0, exitCode);
        Assert.DoesNotContain("other-vault-value-42", output);
        Assert.DoesNotContain("s3cr3t", output);
        Assert.Contains("log [REDACTED: other] end", output);
        Assert.Contains("got [REDACTED: my-secret]", output);
    }

    /// <summary>
    /// Brief T16-S3 (owner decision D2), Linux: with a multi-line secret in the vault the redactor holds
    /// back the end of the output, so a prompt would hide behind it; run releases it when the child waits
    /// for terminal input. The answer is typed only after the prompt has shown; without the release the
    /// child waits forever and the harness's deadline ends the test without the answer.
    /// </summary>
    [LinuxFact]
    public void EndToEnd_Run_PromptVisible_WithPemInVault()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin("token-value-7", "ingest", "token");
        RunTswapWithStdin("-----BEGIN KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END KEY-----", "ingest", "pem");
        var prompt = Path.Combine(_tempDir, "prompt.sh");
        File.WriteAllText(prompt, "printf 'Continue? [y/N] '\nread x\necho \"answer-$x\"\n");

        var (exitCode, output) = RunTswapUnderOuterPty($"run sh \"{prompt}\" {{{{token}}}}", ("Continue? [y/N] ", "y\n"));
        Assert.Contains("answer-y", output);
        Assert.Equal(0, exitCode);
    }

    /// <summary>
    /// RedactingPty 1.0.0's forked child crashed (exit 139, no diagnostic) when the command didn't
    /// exist, on JIT hosts with W^X on (stevedcc/RedactingPty#3, fixed in 1.0.2). tswap's test
    /// binary is a JIT host and its tests used to set DOTNET_EnableWriteXorExecute=0, which hid it.
    /// </summary>
    [UnixFact]
    public void Run_CommandNotFound_UnixPty_Exits127WithDiagnostic()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin("s3cr3t", "ingest", "my-secret");

        var (exitCode, output) = RunTswapUnderOuterPty("run tswap-test-no-such-command {{my-secret}}");
        Assert.Equal(127, exitCode);
        Assert.Contains("redactingpty: exec failed (command not found or not executable)", output);
        Assert.DoesNotContain("s3cr3t", output);
    }

    // --- Brief T56 task 3 (#382): a deleted current folder ---

    /// <summary>
    /// Runs tswap with <paramref name="args"/> from a folder deleted just before: <c>/bin/sh</c> enters it, removes it,
    /// and execs tswap there (MakePsi's environment), so tswap's <c>getcwd</c> fails as in the issue.
    /// </summary>
    private (int exitCode, string stdout, string stderr) RunTswapInADeletedFolder(params string[] args)
    {
        var gone = Path.Combine(_tempDir, "gone-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(gone);
        var psi = MakePsi();
        psi.FileName = "/bin/sh";
        foreach (var arg in (string[])["-c", "cd \"$1\" && rmdir \"$1\" && shift && exec \"$0\" \"$@\"", _binaryPath, gone, .. args])
            psi.ArgumentList.Add(arg);

        using var process = Process.Start(psi)!;
        var stderrTask = process.StandardError.ReadToEndAsync();
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = stderrTask.GetAwaiter().GetResult();
        process.WaitForExit();
        Assert.False(Directory.Exists(gone), "the shell did not delete the folder");
        return (process.ExitCode, stdout, stderr);
    }

    [UnixFact("Windows can't delete a process's current folder, so the state can't arise there")]
    public void Run_InADeletedFolder_TheErrorSaysTheFolderIsGone()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        Assert.Equal(0, RunTswap("create", "s").exitCode);

        var (exit, _, stderr) = RunTswapInADeletedFolder("run", "true", "{{s}}");

        _output.WriteLine(stderr);
        Assert.Equal(1, exit);
        var lines = stderr.Replace("\r\n", "\n").Split('\n');
        var error = Array.FindIndex(lines, l => l.StartsWith("❌ Error: ", StringComparison.Ordinal));
        Assert.True(error >= 0, stderr);
        Assert.Equal(TswapCli.CurrentFolder.GoneText, lines[error + 1]);
    }

    [UnixFact("Windows can't delete a process's current folder, so the state can't arise there")]
    public void Names_InADeletedFolder_WorksWithoutTheHint()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        Assert.Equal(0, RunTswap("create", "s").exitCode);

        var (exit, stdout, stderr) = RunTswapInADeletedFolder("names");

        Assert.Equal(0, exit);
        Assert.StartsWith("s ", stdout);
        Assert.DoesNotContain(TswapCli.CurrentFolder.GoneText, stdout + stderr);
    }

    // --- No args ---

    // --- Unknown command ---

    // --- TSWAP_TEST_KEY validation ---

    [Fact]
    public void TestKey_WrongLengthFails()
    {
        var psi = new ProcessStartInfo
        {
            FileName = _binaryPath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        psi.ArgumentList.Add("init");
        psi.Environment["TSWAP_TEST_KEY"] = "AABB"; // Only 2 bytes, not 32
        psi.Environment["TSWAP_CONFIG_DIR"] = _tempDir;

        using var process = Process.Start(psi)!;
        var stderr = process.StandardError.ReadToEnd();
        process.StandardOutput.ReadToEnd();
        process.WaitForExit();

        Assert.NotEqual(0, process.ExitCode);
        Assert.Contains("32 bytes", stderr);
    }

    // --- End-to-end workflow ---

    [Fact]
    public void EndToEnd_CreateNamesBurnBurned()
    {
        // Full lifecycle: init → create → names → burn → burned
        var (exit1, _, _) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.Equal(0, exit1);

        var (exit2, _, _) = RunTswap("create", "e2e-secret");
        Assert.Equal(0, exit2);

        var (exit3, namesOut, _) = RunTswap("names");
        Assert.Equal(0, exit3);
        Assert.Contains("e2e-secret", namesOut);
        Assert.DoesNotContain("[BURNED]", namesOut);

        var (exit4, _, _) = RunTswap("burn", "e2e-secret", "integration test");
        Assert.Equal(0, exit4);

        var (exit5, namesOut2, _) = RunTswap("names");
        Assert.Equal(0, exit5);
        Assert.Contains("[BURNED]", namesOut2);

        var (exit6, burnedOut, _) = RunTswap("burned");
        Assert.Equal(0, exit6);
        Assert.Contains("e2e-secret", burnedOut);
        Assert.Contains("integration test", burnedOut);
    }

    [Fact]
    public void EndToEnd_IngestAndRun()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin("test-password-123", "ingest", "my-pass");

        // Verify the substituted value is non-empty (can't use redirect/pipe due to
        // exfiltration protection). POSIX: test -n; Windows: a PowerShell script file that
        // checks its argument's length (#105 refuses inline 'pwsh -Command' code).
        var check = Path.Combine(_tempDir, "check.ps1");
        if (OperatingSystem.IsWindows())
            File.WriteAllText(check, "param($v)\nif ($v.Length -gt 0) { exit 0 } else { exit 1 }\n");
        var (exit, _, _) = OperatingSystem.IsWindows()
            ? RunTswap("run", "pwsh", "-NoProfile", "-File", check, "{{my-pass}}")
            : RunTswap("run", "test", "-n", "{{my-pass}}");

        Assert.Equal(0, exit);
    }

    // --- TOTP (brief T58, #374): the published binary's real clock, so shapes and absences only ---

    private const string TotpSeedText = Totp.OtpNetContractTests.Sha1Seed;
    private const string TotpSha1Uri = Totp.OtpNetContractTests.Sha1Uri;
    private const string TotpSha512Uri =
        "otpauth://totp/Example:alice?secret=" + Totp.OtpNetContractTests.Sha512Seed + "&algorithm=SHA512&digits=8";

    /// <summary>Lines of a stream, compared one by one (ctx.Unlock may add a notice before them).</summary>
    private static string[] TotpLines(string text) => text.ReplaceLineEndings("\n").Split('\n', StringSplitOptions.RemoveEmptyEntries);

    private static void AssertNoTotpSecret(string text, string uri, string seed)
    {
        Assert.DoesNotContain(uri, text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(seed, text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("otpauth", text, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(TotpSha1Uri, TotpSeedText, 6)]
    [InlineData(TotpSha512Uri, Totp.OtpNetContractTests.Sha512Seed, 8)]
    public void Totp_PrintsOnlyTheCode_AndHowLongItStaysValid(string uri, string seed, int digits)
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        Assert.Equal(0, RunTswapWithStdin(uri, "ingest", "t").exitCode);

        var (exit, stdout, stderr) = RunTswap("totp", "t");

        Assert.True(exit == 0, stderr);
        Assert.Matches($"^[0-9]{{{digits}}}\n$", stdout.ReplaceLineEndings("\n"));
        Assert.Contains(TotpLines(stderr), line =>
            System.Text.RegularExpressions.Regex.IsMatch(line, @"^Valid for [0-9]+ more seconds? \(a new code every 30 seconds\)\.$"));
        AssertNoTotpSecret(stdout + stderr, uri, seed);
    }

    [Theory]
    [InlineData(TotpSha1Uri, TotpSeedText, 6)]
    [InlineData(TotpSha512Uri, Totp.OtpNetContractTests.Sha512Seed, 8)]
    public void Totp_RunGivesTheChildACode_NeverTheSeed(string uri, string seed, int digits)
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        Assert.Equal(0, RunTswapWithStdin(uri, "ingest", "t").exitCode);

        // The child prints value-free markers only: the length, whether it is all digits, and LEAK for the seed or a URI.
        var lowerSeed = seed.ToLowerInvariant();
        string script;
        (int, string, string) result;
        if (OperatingSystem.IsWindows())
        {
            script = Path.Combine(_tempDir, "shape.ps1");
            File.WriteAllText(script,
                "param($v)\n\"LEN=$($v.Length)\"\nif ($v -match '^[0-9]+$') { 'DIGITS=yes' }\n" +
                $"if ($v -match 'otpauth' -or $v -match '{lowerSeed}') {{ 'LEAK' }}\n");
            result = RunTswap("run", "pwsh", "-NoProfile", "-File", script, "{{t}}");
        }
        else
        {
            script = Path.Combine(_tempDir, "shape.sh");
            File.WriteAllText(script,
                "v=$1\necho \"LEN=${#v}\"\ncase $v in ''|*[!0-9]*) ;; *) echo DIGITS=yes ;; esac\n" +
                "lower=$(printf '%s' \"$v\" | tr 'A-Z' 'a-z')\n" +
                $"case $lower in *otpauth*|*{lowerSeed}*) echo LEAK ;; esac\n");
            result = RunTswap("run", "sh", script, "{{t}}");
        }
        var (exit, stdout, stderr) = result;

        Assert.True(exit == 0, stderr);
        var lines = TotpLines(stdout);
        Assert.DoesNotContain("LEAK", lines);
        Assert.Contains($"LEN={digits}", lines);
        Assert.Contains("DIGITS=yes", lines);
        AssertNoTotpSecret(stdout, uri, seed);
    }

    [Fact]
    public void Totp_NamesJson_MarksTheTotpRecordOnly()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        Assert.Equal(0, RunTswapWithStdin(TotpSha1Uri, "ingest", "t").exitCode);
        Assert.Equal(0, RunTswapWithStdin("plain-value-123", "ingest", "plain").exitCode);

        var (exit, stdout, stderr) = RunTswap("names", "--json");

        Assert.True(exit == 0, stderr);
        using var doc = JsonDocument.Parse(stdout);
        var entries = doc.RootElement.EnumerateArray().ToDictionary(e => e.GetProperty("name").GetString()!);
        Assert.Equal("totp", entries["t"].GetProperty("kind").GetString());
        Assert.False(entries["plain"].TryGetProperty("kind", out _));
    }

    [Fact]
    public void Totp_ARefusedUri_RunAndTotpExitOne_WithoutTheUriOrSeed()
    {
        const string sevenDigits = TotpSha1Uri + "&digits=7";
        RunTswap("init", "--yubikey", "--no-recovery");
        Assert.Equal(0, RunTswapWithStdin(sevenDigits, "ingest", "t").exitCode);
        var noop = Path.Combine(_tempDir, "noop.ps1");
        if (OperatingSystem.IsWindows())
            File.WriteAllText(noop, "exit 0\n");

        var run = OperatingSystem.IsWindows()
            ? RunTswap("run", "pwsh", "-NoProfile", "-File", noop, "{{t}}")
            : RunTswap("run", "true", "{{t}}");
        var totp = RunTswap("totp", "t");

        foreach (var (name, (exit, stdout, stderr)) in new[] { ("run", run), ("totp", totp) })
        {
            Assert.True(exit == 1, $"{name}: exit {exit}\n{stderr}");
            Assert.Contains("(digits must be 6 or 8)", stderr);
            AssertNoTotpSecret(stdout + stderr, sevenDigits, TotpSeedText);
        }
    }

    // --- Apply ---

    // --- Check ---

    // --- Init: new config fields ---

    // --- Export / Import ---

    // --- Migrate ---

    // --- tocomment: security ---

    // --- PTY P/Invoke helpers (used by Run_FirstLineOfStdoutNotDropped_UnixPty) ---

    /// <summary>Reads what is left in <paramref name="masterFd"/> without waiting (the child has exited).</summary>
    private static void DrainMaster(int masterFd, StringBuilder sb, byte[] buf)
    {
        while (true)
        {
            var pfd = new TestPollFd { fd = masterFd, events = 1 }; // POLLIN
            if (PtyPoll(ref pfd, 1, 0) <= 0)
                return;
            int n = (int)PtyRead(masterFd, buf, (nint)buf.Length);
            if (n <= 0)
                return;
            sb.Append(Encoding.UTF8.GetString(buf, 0, n));
        }
    }

    // openpty: try libc first (glibc 2.34+ / Fedora 35+ / Ubuntu 22.04+), then libutil.
    [DllImport("libc",    EntryPoint = "openpty", SetLastError = true)]
    private static extern int openpty_libc(ref int amaster, ref int aslave, [Out] byte[] name, IntPtr termp, IntPtr winp);

    [DllImport("libutil", EntryPoint = "openpty", SetLastError = true)]
    private static extern int openpty_libutil(ref int amaster, ref int aslave, [Out] byte[] name, IntPtr termp, IntPtr winp);

    [DllImport("libc", EntryPoint = "read",  SetLastError = true)]
    private static extern nint PtyRead(int fd, [Out] byte[] buf, nint count);

    [DllImport("libc", EntryPoint = "write", SetLastError = true)]
    private static extern nint PtyWrite(int fd, [In] byte[] buf, nint count);

    [DllImport("libc", EntryPoint = "close")]
    private static extern int PtyClose(int fd);

    [StructLayout(LayoutKind.Sequential)]
    private struct TestPollFd { public int fd; public short events; public short revents; }

    [DllImport("libc", EntryPoint = "poll", SetLastError = true)]
    private static extern int PtyPoll(ref TestPollFd fds, uint nfds, int timeout);

    /// <summary>
    /// Opens a pseudo-terminal pair through <see cref="OpenPtyThrough"/>: returns openpty's result (&lt; 0 on failure)
    /// and fails the test where neither libc nor libutil exports openpty (#362).
    /// </summary>
    private static int OpenPty(ref int masterFd, ref int slaveFd, byte[] nameBuf)
    {
        int master = masterFd, slave = slaveFd;
        var ret = OpenPtyThrough(
            () => openpty_libc(ref master, ref slave, nameBuf, IntPtr.Zero, IntPtr.Zero),
            () => openpty_libutil(ref master, ref slave, nameBuf, IntPtr.Zero, IntPtr.Zero));
        masterFd = master;
        slaveFd = slave;
        return ret;
    }

    /// <summary>
    /// The probe order behind <see cref="OpenPty"/> (#362): <paramref name="libc"/>, then <paramref name="libutil"/> when
    /// libc lacks the library or the symbol. On Linux and macOS openpty always exists, so finding it in neither fails the
    /// test (<see cref="OpenPtyUnavailable"/>) instead of letting it pass without asserting. A returned value, a failure
    /// (&lt; 0) included, is returned; any other exception propagates.
    /// </summary>
    internal static int OpenPtyThrough(Func<int> libc, Func<int> libutil)
    {
        try { return libc(); }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException) { }
        try { return libutil(); }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException) { }
        throw OpenPtyUnavailable();
    }

    // Starts tswap with a PTY so ReadPassword enters interactive mode, then sends
    // Ctrl+C (0x03) until the process exits.  Two triggers fire a send (subject to a
    // 1-second cooldown between sends):
    //   • quiescent: 500 ms of silence after any output — process is blocked in ReadKey
    //   • prompt match: waitForPrompt text appears in accumulated output
    // Early sends (before TreatControlCAsInput=true is set) generate SIGINT with no
    // foreground pgid, which is silently dropped; the process keeps running and more
    // output arrives, resetting the quiescent timer for another attempt.
    // Returns (exitCode, output, loopEnd); fails the test if openpty is unavailable (#362).
    // loopEnd says why the read loop ended (for failure messages; macOS flake, #210).
    // As in EnrolOnPty.Run, the finally kills and reaps the child on every path before the fds close.
    private (int exitCode, string output, string loopEnd) RunTswapWithPtyCtrlC(string waitForPrompt, params IEnumerable<string> args)
    {
        var nameBuf = new byte[256];
        int masterFd = -1, slaveFd = -1;
        int ptyRet = OpenPty(ref masterFd, ref slaveFd, nameBuf);
        if (ptyRet < 0) throw new Exception($"openpty failed (errno {Marshal.GetLastPInvokeError()})");

        var slavePath = Encoding.ASCII.GetString(nameBuf, 0,
            Array.IndexOf(nameBuf, (byte)0) is int z and >= 0 ? z : nameBuf.Length);

        var quotedArgs = string.Join(" ", args.Select(a => $"\"{a}\""));
        var scriptPath = Path.Combine(_tempDir, $"pty_ctrlc_{Guid.NewGuid():N}.sh");
        File.WriteAllText(scriptPath,
            $"#!/bin/bash\n" +
            $"exec <\"{slavePath}\" >\"{slavePath}\" 2>\"{slavePath}\"\n" +
            $"exec \"{_binaryPath}\" {quotedArgs}\n");

        var psi = new ProcessStartInfo { FileName = "bash", UseShellExecute = false, CreateNoWindow = true };
        psi.ArgumentList.Add(scriptPath);
        psi.Environment["TSWAP_TEST_KEY"] = _testKeyHex;
        psi.Environment["TSWAP_TEST_SUDO_BYPASS"] = "1";
        psi.Environment["TSWAP_CONFIG_DIR"] = _tempDir;

        var sb = new StringBuilder();
        var buf = new byte[4096];
        var deadline = DateTime.UtcNow.AddSeconds(120);
        DateTime? lastDataAt = null;
        DateTime lastCtrlCAt = DateTime.MinValue;
        bool promptSeen = false;
        // Why the read loop ended, reported in the test's failure message (macOS flake, #210).
        string loopEnd = "deadline";
        var started = DateTime.UtcNow;
        // searchFrom tracks how much of sb has already been scanned for waitForPrompt,
        // leaving a (prompt.Length - 1) overlap to catch matches that straddle chunks.
        int searchFrom = 0;
        const int EINTR = 4;
        int eagain = OperatingSystem.IsLinux() ? 11 : 35;

        void TrySendCtrlC()
        {
            if (DateTime.UtcNow - lastCtrlCAt < TimeSpan.FromMilliseconds(1000)) return;
            // Retry on EINTR/EAGAIN so Ctrl+C is always delivered.
            byte[] ctrlC = [0x03];
            nint written;
            do { written = PtyWrite(masterFd, ctrlC, 1); }
            while (written < 0 && Marshal.GetLastPInvokeError() is int e && (e == EINTR || e == eagain));
            if (written == 1) lastCtrlCAt = DateTime.UtcNow;
        }

        // Open the try/finally before Process.Start so the cleanup runs even if Start throws.
        Process? process = null;
        try
        {
            process = Process.Start(psi)!;
            // The parent keeps its copy of the slave open until it is done (#234). On macOS CI the master reported
            // EOF (revents POLLIN|POLLHUP) tens of ms after start, before tswap printed anything; why is not proven
            // (#210 found that a 1 s delay before the child opens the slave does not reproduce it). The master
            // reports a hang-up only when no slave fd is open, so holding one rules out any early EOF; the slave is
            // held only as that anchor (the parent never reads or writes it). The loop therefore ends when the
            // child has exited, after a last drain of the master.
            while (DateTime.UtcNow < deadline)
            {
                var pfd = new TestPollFd { fd = masterFd, events = 1 }; // POLLIN
                int pr = PtyPoll(ref pfd, 1, 200);
                if (pr == 0)
                {
                    if (process.HasExited)
                    {
                        DrainMaster(masterFd, sb, buf); // whatever it wrote after this poll timed out
                        loopEnd = "child exited, master drained";
                        break;
                    }
                    // No new data for 200 ms. Fire if quiescent for 500 ms total.
                    if (lastDataAt.HasValue &&
                        DateTime.UtcNow - lastDataAt.Value > TimeSpan.FromMilliseconds(500))
                        TrySendCtrlC();
                    continue;
                }
                if (pr < 0)
                {
                    var pollErrno = Marshal.GetLastPInvokeError();
                    if (pollErrno == EINTR) continue;
                    loopEnd = $"poll error errno={pollErrno}";
                    break;
                }
                int n = (int)PtyRead(masterFd, buf, (nint)buf.Length);
                if (n > 0)
                {
                    sb.Append(Encoding.UTF8.GetString(buf, 0, n));
                    lastDataAt = DateTime.UtcNow;
                    // Scan only the newly appended region (plus overlap) rather than
                    // re-materialising the full buffer on every chunk.
                    if (!promptSeen)
                    {
                        int scanFrom = Math.Max(0, searchFrom - waitForPrompt.Length + 1);
                        if (sb.ToString(scanFrom, sb.Length - scanFrom).Contains(waitForPrompt))
                            promptSeen = true;
                        searchFrom = sb.Length;
                    }
                    if (promptSeen)
                        TrySendCtrlC();
                    continue;
                }
                if (n == 0) { loopEnd = $"EOF (revents=0x{pfd.revents:x})"; break; }
                var errno = Marshal.GetLastPInvokeError();
                if (errno == EINTR || errno == eagain) continue;
                loopEnd = $"read error errno={errno} (revents=0x{pfd.revents:x})";
                break; // EIO or other terminal error
            }

            loopEnd += $" after {(DateTime.UtcNow - started).TotalMilliseconds:F0} ms, child exited: {process.HasExited}, prompt seen: {promptSeen}, Ctrl-C sent: {lastCtrlCAt != DateTime.MinValue}";
            if (!process.WaitForExit(TimeSpan.FromSeconds(10)))
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit();
            }

            return (process.ExitCode, sb.ToString(), loopEnd);
        }
        finally
        {
            if (process is not null)
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                    process.WaitForExit(TimeSpan.FromSeconds(10));
                }
                process.Dispose();
            }
            if (masterFd != -1) { PtyClose(masterFd); masterFd = -1; }
            if (slaveFd  != -1) { PtyClose(slaveFd);  slaveFd  = -1; }
        }
    }

    // --- brief T34 review round 1: the Enter gate of 'slot enrol' on a real terminal ---

    /// <summary>
    /// The joining machine's view of an interactive <c>slot enrol --via</c> on a real pseudo-terminal: a fake <c>ssh</c>
    /// first on PATH (it drops ssh's options and the destination and runs the remote command), and a host whose
    /// <c>--remote-tswap</c> wrapper runs this binary with the host's own config folder. Both sides use the simulated TPM
    /// of test mode, so nothing asks a question before the Enter gate. Where <c>setsid</c> exists (Linux), the terminal
    /// is tswap's controlling terminal, so a Ctrl-C the line discipline doesn't pass through is a real SIGINT.
    /// </summary>
    private sealed class EnrolOnPty(string tempDir, string binaryPath, string testKeyHex)
    {
        public string HostDir { get; } = Path.Combine(tempDir, "host");
        public string JoinerDir { get; } = Path.Combine(tempDir, "joiner");
        private string BinDir => Path.Combine(tempDir, "bin");
        private string HostWrapper => Path.Combine(BinDir, "host-tswap");
        public string HostKeyringPath => Path.Combine(HostDir, "vault", "keyring");

        /// <summary>The host's TPM vault, the fake ssh and the host wrapper.</summary>
        public void SetUp()
        {
            Directory.CreateDirectory(HostDir);
            Directory.CreateDirectory(JoinerDir);
            Directory.CreateDirectory(BinDir);
            using (var init = Start(HostDir, binaryPath, ["init", "--tpm", "--no-password", "--no-recovery"]))
            {
                init.StandardInput.Close();
                // Review round 3 (3): both pipes read at once (neither can fill and block init), and a bounded wait.
                var stdout = init.StandardOutput.ReadToEndAsync();
                var stderr = init.StandardError.ReadToEndAsync();
                if (!init.WaitForExit(TimeSpan.FromSeconds(30)))
                {
                    init.Kill(entireProcessTree: true);
                    init.WaitForExit(TimeSpan.FromSeconds(10));
                    Assert.Fail("the host's init didn't finish within 30 s");
                }
                init.WaitForExit(); // the exit is known; this only lets the two reads finish
                Assert.True(Task.WaitAll([stdout, stderr], TimeSpan.FromSeconds(10)), "the host's init output wasn't read to its end");
                if (init.ExitCode != 0)
                    Assert.Fail($"the host's init exited {init.ExitCode}\nstdout:\n{stdout.Result}\nstderr:\n{stderr.Result}");
            }

            // ProcessSshTransport's two shapes (BuildArgv, EndSession): 'ssh -T|-t [-o ControlMaster=auto -o ControlPath=<p>
            // -o ControlPersist=60] -- <destination> <remote command as one word>', and 'ssh -o ControlPath=<p> -O exit --
            // <destination>', which ends a shared session. Review round 3 (4): anything else fails loudly (exit 97), and the
            // command is passed on whole ("$*", so no word after the first is dropped should it ever come split).
            var ssh = Path.Combine(BinDir, "ssh");
            File.WriteAllText(ssh,
                "#!/bin/sh\n" +
                "argv=\"$*\"\n" +
                "found=0\nend=0\n" +
                "while [ $# -gt 0 ]; do\n" +
                "  a=\"$1\"; shift\n" +
                "  if [ \"$a\" = \"--\" ]; then found=1; break; fi\n" +
                "  if [ \"$a\" = \"-O\" ] && [ \"${1:-}\" = \"exit\" ]; then end=1; fi\n" +
                "done\n" +
                "if [ $found -eq 0 ] || [ $# -lt 1 ]; then echo \"fake ssh: unexpected argv: $argv\" >&2; exit 97; fi\n" +
                "shift\n" + // the destination
                "if [ $# -eq 0 ]; then\n" +
                "  if [ $end -eq 1 ]; then exit 0; fi\n" +
                "  echo \"fake ssh: unexpected argv: $argv\" >&2; exit 97\n" +
                "fi\n" +
                "exec sh -c \"$*\"\n");
            File.WriteAllText(HostWrapper,
                $"#!/bin/sh\nTSWAP_CONFIG_DIR='{HostDir}' exec '{binaryPath}' \"$@\"\n");
            if (OperatingSystem.IsWindows())
                return; // the callers are Unix-only ([UnixFact]); this keeps the analyser satisfied
            const UnixFileMode Exec = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            File.SetUnixFileMode(ssh, Exec);
            File.SetUnixFileMode(HostWrapper, Exec);
        }

        private Process Start(string configDir, string program, string[] args)
        {
            var psi = new ProcessStartInfo(program)
            {
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                UseShellExecute = false, CreateNoWindow = true,
            };
            foreach (var a in args)
                psi.ArgumentList.Add(a);
            Environment(psi.Environment, configDir);
            return Process.Start(psi)!;
        }

        private void Environment(IDictionary<string, string?> env, string configDir)
        {
            env["TSWAP_TEST_KEY"] = testKeyHex;
            env["TSWAP_TEST_SUDO_BYPASS"] = "1";
            env["TSWAP_CONFIG_DIR"] = configDir;
            env["PATH"] = BinDir + ":" + System.Environment.GetEnvironmentVariable("PATH");
            // The shared-connection socket folder: inside the test's folder, never the user's runtime folder.
            var run = Path.Combine(tempDir, "run");
            Directory.CreateDirectory(run);
            env["XDG_RUNTIME_DIR"] = run;
            env.Remove("SUDO_USER");
        }

        /// <summary>
        /// Runs <c>slot enrol</c> on the joining side with its stdin, stdout and stderr on a new pseudo-terminal's slave,
        /// and hands <paramref name="drive"/> a session on the master. Fails the test where openpty isn't available (#362).
        /// </summary>
        public (int ExitCode, string Output, bool Killed) Run(Action<PtyDriver> drive)
        {
            var nameBuf = new byte[256];
            int masterFd = -1, slaveFd = -1;
            int ptyRet = OpenPty(ref masterFd, ref slaveFd, nameBuf);
            if (ptyRet < 0)
                throw new Exception($"openpty failed (errno {Marshal.GetLastPInvokeError()})");
            var slavePath = Encoding.ASCII.GetString(nameBuf, 0, Array.IndexOf(nameBuf, (byte)0) is int z and >= 0 ? z : nameBuf.Length);
            var script = Path.Combine(tempDir, "enrol-on-pty.sh");
            File.WriteAllText(script,
                "#!/bin/bash\n" +
                $"exec <\"{slavePath}\" >\"{slavePath}\" 2>\"{slavePath}\"\n" +
                $"exec \"{binaryPath}\" slot enrol --via me@host --tpm --no-password --no-remote-sudo --remote-tswap \"{HostWrapper}\"\n");
            // setsid: a new session, whose leader (bash, then tswap) takes the slave it opens as its controlling terminal.
            var setsid = File.Exists("/usr/bin/setsid") ? "/usr/bin/setsid" : null;
            var psi = new ProcessStartInfo(setsid ?? "bash") { UseShellExecute = false, CreateNoWindow = true };
            if (setsid is not null)
                psi.ArgumentList.Add("bash");
            psi.ArgumentList.Add(script);
            Environment(psi.Environment, JoinerDir);
            Process? process = null;
            try
            {
                process = Process.Start(psi)!;
                var driver = new PtyDriver(masterFd, slaveFd, process);
                drive(driver);
                var killed = !driver.WaitForExit(TimeSpan.FromSeconds(60));
                if (killed)
                {
                    process.Kill(entireProcessTree: true);
                    Assert.True(process.WaitForExit(TimeSpan.FromSeconds(10)), "tswap's process tree didn't end after the kill");
                }
                return (process.ExitCode, driver.Output, killed);
            }
            finally
            {
                // Review round 3 (2): on every path, a failed assertion in drive included, the tree is killed and reaped
                // before the terminal's fds close, so no tswap, bash or setsid outlives the test.
                if (process is not null)
                {
                    if (!process.HasExited)
                    {
                        process.Kill(entireProcessTree: true);
                        process.WaitForExit(TimeSpan.FromSeconds(10));
                    }
                    process.Dispose();
                }
                if (masterFd != -1) PtyClose(masterFd);
                if (slaveFd != -1) PtyClose(slaveFd); // held as the anchor against an early EOF (#234)
            }
        }
    }

    /// <summary>
    /// A pseudo-terminal's master side: what the child wrote so far, and typing into it. Every wait is poll() on the
    /// master with a deadline, never a sleep.
    /// </summary>
    private sealed class PtyDriver(int masterFd, int slaveFd, Process process)
    {
        private readonly MemoryStream _output = new();
        private readonly byte[] _buf = new byte[4096];

        /// <summary>Everything read so far, decoded at once (review round 3 (6): a UTF-8 sequence split across reads stays whole).</summary>
        public string Output => Encoding.UTF8.GetString(_output.GetBuffer(), 0, (int)_output.Length);

        /// <summary>Reads what is ready within <paramref name="waitMs"/>; true when something was read.</summary>
        private bool Pump(int waitMs)
        {
            var pfd = new TestPollFd { fd = masterFd, events = 1 };
            int pr = PtyPoll(ref pfd, 1, waitMs);
            if (pr <= 0)
                return false;
            int n = (int)PtyRead(masterFd, _buf, (nint)_buf.Length);
            if (n <= 0)
                return false;
            _output.Write(_buf, 0, n);
            return true;
        }

        /// <summary>Brief B3c (#171), review r1: a failed wait doesn't print the terminal's text (it may hold a value).</summary>
        public bool Quiet { get; init; }

        private string Shown => Quiet ? "(not shown)" : Output;

        /// <summary>Reads until <paramref name="text"/> has appeared <paramref name="times"/> times (or tswap exited, or the deadline).</summary>
        public void WaitFor(string text, int times = 1, int seconds = 60)
        {
            var deadline = DateTime.UtcNow.AddSeconds(seconds);
            while (Count(Output, text) < times)
            {
                if (process.HasExited)
                {
                    while (Pump(0)) { }
                    Assert.True(Count(Output, text) >= times, $"'{text}' (x{times}) never appeared before tswap exited; the terminal showed:\n{Shown}");
                    return;
                }
                Assert.True(DateTime.UtcNow < deadline, $"'{text}' (x{times}) never appeared; the terminal showed:\n{Shown}");
                Pump(200);
            }
        }

        /// <summary>
        /// Reads until tswap is inside a key read: ICANON and ISIG both off (<c>TerminalLocalFlags.InKeyRead</c>). After the
        /// first read ICANON stays off, so only ISIG, which the read turns off after its type-ahead discard (#293), shows
        /// that a later read has started. A key typed before that is discarded, or, with ISIG on, a Ctrl-C becomes a
        /// SIGINT (#413).
        /// </summary>
        public void WaitForKeyRead(int seconds = 60)
        {
            var deadline = DateTime.UtcNow.AddSeconds(seconds);
            while (LocalFlags() is var flags && !TerminalLocalFlags.InKeyRead(flags, OperatingSystem.IsMacOS()))
            {
                Assert.True(!process.HasExited && DateTime.UtcNow < deadline,
                    $"tswap never entered a key read (c_lflag 0x{flags:x}); the terminal showed:\n{Output}");
                Pump(50);
            }
        }

        /// <summary>The terminal's c_lflag (Linux: 32 bits at byte 12; macOS: 64 bits at byte 24).</summary>
        private ulong LocalFlags()
        {
            var termios = new byte[256];
            Assert.Equal(0, PtyGetAttr(slaveFd, termios));
            return OperatingSystem.IsMacOS() ? BitConverter.ToUInt64(termios, 24) : BitConverter.ToUInt32(termios, 12);
        }

        public void Type(string keys)
        {
            var bytes = Encoding.UTF8.GetBytes(keys);
            Assert.Equal(bytes.Length, (int)PtyWrite(masterFd, bytes, bytes.Length));
        }

        /// <summary>Reads until the child has exited (true) or the timeout; then drains the master.</summary>
        public bool WaitForExit(TimeSpan timeout)
        {
            var deadline = DateTime.UtcNow + timeout;
            while (!process.HasExited && DateTime.UtcNow < deadline)
                Pump(200);
            while (Pump(0)) { }
            return process.HasExited;
        }
    }

    [DllImport("libc", EntryPoint = "tcgetattr", SetLastError = true)]
    private static extern int PtyGetAttr(int fd, [Out] byte[] termios);

    /// <summary>
    /// Review round 3 (1), #362: the PTY tests run on Linux and macOS only ([UnixFact], [LinuxFact]), where openpty must
    /// exist; its absence (neither libc nor libutil exports it, found by <see cref="OpenPtyThrough"/>) is a failure, never
    /// a silent pass.
    /// </summary>
    private static Exception OpenPtyUnavailable()
    {
        Assert.Fail("openpty is not available here (neither libc nor libutil exports it), on a platform this test covers");
        return new UnreachableException();
    }

    private const string EnterGatePrompt = "Press Enter to accept it here. ";
    private const string NotConfirmed = "The approve file's fingerprint wasn't confirmed, so it was not accepted. This machine's pending request is kept;";

    /// <summary>The joining side's state after a gate that didn't accept: the request kept, no approve file, the host unchanged.</summary>
    private static void AssertTheRequestIsKept(EnrolOnPty enrol, byte[] hostKeyring, int exitCode, string output, bool killed)
    {
        Assert.False(killed, "tswap didn't exit by itself; the terminal showed:\n" + output);
        Assert.Contains(NotConfirmed, output.ReplaceLineEndings(" ").Replace("  ", " "));
        Assert.Equal(1, exitCode); // not 130 or a signal: the gate's own refusal
        var folder = Assert.Single(Directory.GetDirectories(Path.Combine(enrol.JoinerDir, "enrol")));
        Assert.True(File.Exists(Path.Combine(folder, "request.json")));
        Assert.False(File.Exists(Path.Combine(folder, "approve.json")), "approve.json was left behind");
        using var config = JsonDocument.Parse(File.ReadAllText(Path.Combine(enrol.JoinerDir, "config.json")));
        Assert.Equal(JsonValueKind.String, config.RootElement.GetProperty("PendingSlotId").ValueKind);
        Assert.Equal(hostKeyring, File.ReadAllBytes(enrol.HostKeyringPath));
    }

    [UnixFact]
    public void Enrol_CtrlCAtTheEnterGate_OnARealTerminal_KeepsTheRequest()
    {
        var enrol = new EnrolOnPty(_tempDir, _binaryPath, _testKeyHex);
        enrol.SetUp();
        var hostKeyring = File.ReadAllBytes(enrol.HostKeyringPath);

        var (exitCode, output, killed) = enrol.Run(pty =>
        {
            pty.WaitFor(EnterGatePrompt);
            pty.WaitForKeyRead();
            pty.Type("\x03");
            pty.WaitFor("wasn't confirmed");
        });

        AssertTheRequestIsKept(enrol, hostKeyring, exitCode, output, killed);
    }

    [UnixFact]
    public void Enrol_CtrlDOnAnEmptyLineAtTheEnterGate_OnARealTerminal_KeepsTheRequest()
    {
        var enrol = new EnrolOnPty(_tempDir, _binaryPath, _testKeyHex);
        enrol.SetUp();
        var hostKeyring = File.ReadAllBytes(enrol.HostKeyringPath);

        var (exitCode, output, killed) = enrol.Run(pty =>
        {
            pty.WaitFor(EnterGatePrompt);
            pty.WaitForKeyRead();
            pty.Type("\x04");
            pty.WaitFor("wasn't confirmed");
        });

        AssertTheRequestIsKept(enrol, hostKeyring, exitCode, output, killed);
    }

    /// <summary>Typed text at the gate is not echoed and is not the Enter: the retry text, then the gate again (ended with Ctrl-C).</summary>
    [UnixFact]
    public void Enrol_TypedTextAtTheEnterGate_OnARealTerminal_IsNotShownAndAsksAgain()
    {
        var enrol = new EnrolOnPty(_tempDir, _binaryPath, _testKeyHex);
        enrol.SetUp();
        var hostKeyring = File.ReadAllBytes(enrol.HostKeyringPath);
        var afterGate = "";

        var (exitCode, output, killed) = enrol.Run(pty =>
        {
            pty.WaitFor(EnterGatePrompt);
            var before = pty.Output.Length;
            pty.WaitForKeyRead();
            pty.Type("zq7x\r");
            pty.WaitFor("Nothing was typed in, just press Enter");
            pty.WaitFor(EnterGatePrompt, times: 2);
            afterGate = pty.Output[before..];
            pty.WaitForKeyRead();
            pty.Type("\x03");
            pty.WaitFor("wasn't confirmed");
        });

        Assert.Contains("(what you typed was not shown or used).", afterGate);
        Assert.DoesNotContain("zq7x", output);
        AssertTheRequestIsKept(enrol, hostKeyring, exitCode, output, killed);
    }

    /// <summary>The exit code .NET reports for a child ended by SIGINT (128 + 2); observed on Linux.</summary>
    private const int EndedBySigint = 130;

    /// <summary>
    /// How long an early Ctrl-C has to end tswap before it counts as dropped. Both landings that end tswap (the SIGINT, the
    /// gate's refusal) do it at once; the window only has to cover a slow runner, and it is the wait on every macOS run.
    /// </summary>
    private static readonly TimeSpan EarlyCtrlCWindow = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Brief T56 (#361): a Ctrl-C typed as soon as the gate's prompt shows, without waiting for the key read. Where it lands
    /// depends on whether tswap reached the read first, and on whether the terminal is tswap's controlling terminal:
    /// <list type="bullet">
    /// <item>inside the read, Ctrl-C is a key and the gate refuses (exit 1);</item>
    /// <item>before it, on a controlling terminal (Linux, where the harness starts tswap under <c>setsid</c>), the line
    /// discipline sends SIGINT and tswap dies by the signal (exit 130);</item>
    /// <item>before it, on a terminal that is not the controlling terminal (macOS, which has no <c>/usr/bin/setsid</c>), the
    /// SIGINT has no foreground process group and is dropped (or the byte is queued and the gate's type-ahead discard, #293,
    /// eats it), so tswap stays at the gate. The test then finishes the gate itself: it waits for the key read and types
    /// Ctrl-C again, and the gate refuses (exit 1).</item>
    /// </list>
    /// All three are correct, and all leave the same state, since approve.json is written only after the Enter: the request
    /// kept, no approve file, the host unchanged. The test output names the landing.
    /// (Not <see cref="AssertTheRequestIsKept"/>, which pins exit 1 for the gate's own refusal.)
    /// </summary>
    [UnixFact]
    public void Enrol_CtrlCAsSoonAsThePromptShows_OnARealTerminal_LeavesNoApproveFile()
    {
        var enrol = new EnrolOnPty(_tempDir, _binaryPath, _testKeyHex);
        enrol.SetUp();
        var hostKeyring = File.ReadAllBytes(enrol.HostKeyringPath);
        var dropped = false;

        var (exitCode, output, killed) = enrol.Run(pty =>
        {
            pty.WaitFor(EnterGatePrompt);
            pty.Type("\x03");
            if (pty.WaitForExit(EarlyCtrlCWindow))
                return;
            dropped = true;
            pty.WaitForKeyRead();
            pty.Type("\x03");
            pty.WaitFor("wasn't confirmed");
        });

        Assert.False(killed, "tswap didn't exit by itself; the terminal showed:\n" + output);
        var refused = output.ReplaceLineEndings(" ").Replace("  ", " ").Contains(NotConfirmed, StringComparison.Ordinal);
        var landing = (dropped, exitCode, refused) switch
        {
            (false, 1, true) => "refused at the key read",
            (false, EndedBySigint, false) => "SIGINT before the key read",
            (true, 1, true) => "Ctrl-C dropped before the key read, then refused at the key read",
            _ => null,
        };
        // The label is inferred from the window: a first Ctrl-C queued as type-ahead that refuses only after
        // the window is recorded as "dropped, then refused". The assertions are the same either way.
        _output.WriteLine($"landing: {landing ?? "none of the expected ones"} (exit code {exitCode})");
        Assert.True(landing is not null,
            $"exit code {exitCode}, the gate's refusal {(refused ? "shown" : "not shown")}, the first Ctrl-C {(dropped ? "dropped" : "not dropped")}; the terminal showed:\n{output}");
        var folder = Assert.Single(Directory.GetDirectories(Path.Combine(enrol.JoinerDir, "enrol")));
        Assert.True(File.Exists(Path.Combine(folder, "request.json")));
        Assert.False(File.Exists(Path.Combine(folder, "approve.json")), "approve.json was left behind");
        using var config = JsonDocument.Parse(File.ReadAllText(Path.Combine(enrol.JoinerDir, "config.json")));
        Assert.Equal(JsonValueKind.String, config.RootElement.GetProperty("PendingSlotId").ValueKind);
        Assert.Equal(hostKeyring, File.ReadAllBytes(enrol.HostKeyringPath));
    }

    // --- issue #85: Ctrl+C during ReadPassword restores terminal and prints "Cancelled" ---
    // These tests require a PTY so ReadPassword takes the interactive path.
    // Before the fix, Ctrl+C raised SIGINT and the process died without printing "Cancelled".
    // After the fix, TreatControlCAsInput intercepts it, the finally block resets the flag,
    // OperationCanceledException propagates to the top-level handler, and "Cancelled" is printed.

    [UnixFact]
    public void Add_CtrlC_DuringPasswordPrompt_PrintsCancelledAndExits130()
    {
        RunTswap("init", "--yubikey", "--no-recovery");

        var (exitCode, output, loopEnd) = RunTswapWithPtyCtrlC("Secret value for", "add", "ctrlc-secret");

        Assert.True(exitCode == 130, $"Expected exit 130, got {exitCode}. PTY output: [{output}]. Read loop: {loopEnd}");
        Assert.True(output.Contains("Cancelled"), $"Expected 'Cancelled' in PTY output: [{output}]. Read loop: {loopEnd}");
    }

    [UnixFact]
    public void Export_CtrlC_DuringPassphrasePrompt_PrintsCancelledAndExits130()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswap("create", "a-secret");
        var exportPath = Path.Combine(_tempDir, "ctrlc-export.enc");

        var (exitCode, output, loopEnd) = RunTswapWithPtyCtrlC("Export passphrase:", "export", exportPath);

        Assert.True(exitCode == 130, $"Expected exit 130, got {exitCode}. PTY output: [{output}]. Read loop: {loopEnd}");
        Assert.True(output.Contains("Cancelled"), $"Expected 'Cancelled' in PTY output: [{output}]. Read loop: {loopEnd}");
        Assert.False(File.Exists(exportPath), $"export file must not be created on cancellation. Read loop: {loopEnd}");
    }

    [UnixFact]
    public void Import_CtrlC_DuringPassphrasePrompt_PrintsCancelledAndExits130()
    {
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswap("create", "a-secret");
        var exportPath = Path.Combine(_tempDir, "ctrlc-import.enc");
        RunTswapWithStdin("passphrase\npassphrase\n", "export", exportPath);

        var (exitCode, output, loopEnd) = RunTswapWithPtyCtrlC("Import passphrase:", "import", exportPath);

        Assert.True(exitCode == 130, $"Expected exit 130, got {exitCode}. PTY output: [{output}]. Read loop: {loopEnd}");
        Assert.True(output.Contains("Cancelled"), $"Expected 'Cancelled' in PTY output: [{output}]. Read loop: {loopEnd}");
    }

    // --- Windows ConPTY coverage ---

    /// <summary>
    /// Exercises the real WindowsPty (ConPTY) code path, which no other test reaches:
    /// the test creates an *outer* pseudoconsole and launches tswap attached to it, so
    /// tswap's stdio is a genuine console (IsOutputRedirected == false) and
    /// PtyRunnerFactory selects WindowsPty for the child it spawns. Output is captured
    /// from the outer ConPTY pipe — it carries VT sequences, so assertions use
    /// substring checks on the rendered text. Skipped off Windows and before Windows 10 1809
    /// (no ConPTY there) by [WindowsConPtyFact].
    /// </summary>
    [WindowsConPtyFact]
    public void Run_CompoundCommand_RedactedOutput_WindowsConPty()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
            throw new UnreachableException("[WindowsConPtyFact] runs this test only on Windows 10 1809 or later");

        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin("s3cr3t-conpty-value", "ingest", "my-secret");

        // The child prints everything and then stays alive briefly: Server 2022's
        // conhost doesn't paint very short sessions until client disconnect, and that
        // teardown flush races pseudoconsole close at both nesting levels — an
        // instantly-exiting child can render as a blank session. The trailing sleep
        // gives the paint timers at both levels time to emit the text while the
        // sessions are alive (also the realistic shape of production commands).
        // -v makes tswap print verbose lines directly to its stdout (the outer console)
        // BEFORE any PTY work — separating "tswap's console writes are lost" from "the
        // inner ConPTY pipeline lost the child's output" in a single capture. Note the
        // verbose 'Executing:' line contains the literal command words, so assertions
        // use only strings unique to each pipeline stage: the verbose token line
        // (pre-PTY) and the redaction marker (only ever emitted from redacted child
        // output). The raw secret never appears in verbose output (it is masked).
        // #105 refuses inline 'pwsh -Command' code, so the child is a script file taking the
        // secret as its argument; the printed sequence and the assertions are unchanged.
        // Brief T7 item 2 (#182): -v is tswap's only before the command name, so it moved there.
        var printScript = Path.Combine(_tempDir, "print3.ps1");
        File.WriteAllText(printScript,
            "param($v)\nWrite-Output before\nWrite-Output $v\nWrite-Output after\nStart-Sleep -Milliseconds 1500\n");
        var (exitCode, output) = RunTswapInConPty(waitForOutput: "[REDACTED: my-secret]",
            "-v", "run", "pwsh", "-NoProfile", "-File", printScript, "{{my-secret}}");

        // Assert via Assert.True with the full escaped capture: xunit truncates the
        // haystack in Contains failures, which hides the VT stream needed to diagnose
        // ConPTY behaviour on CI machines we can't reproduce on locally.
        var dump = $"exit={exitCode} ConPTY output ({output.Length} chars): [{EscapeVt(output)}]";
        Assert.True(exitCode == 0, $"Expected exit 0. {dump}");
        Assert.True(output.Contains("Found tokens: my-secret"),
            $"verbose marker missing — tswap's own console writes are not reaching the outer ConPTY. {dump}");
        Assert.False(output.Contains("s3cr3t-conpty-value"), $"raw secret leaked. {dump}");
        Assert.True(output.Contains("[REDACTED: my-secret]"),
            $"redaction marker missing — the inner ConPTY pipeline lost the child's output. {dump}");
    }

    /// <summary>
    /// Brief T35 Task 3 (#348.2, #294.4): tswap's glyphs reach a console as themselves. Before the change tswap
    /// wrote the OEM code page's best fit, which the outer pseudo console renders as '?' and 'V'. Windows only
    /// (CI): skipped off Windows and before Windows 10 1809 by [WindowsConPtyFact].
    /// Two captures, each waiting for an ASCII sentinel printed before and after the change (A8); short fragments
    /// only, since ConPTY may wrap long lines, and no banner wording (A18).
    /// </summary>
    [WindowsConPtyFact]
    public void Glyphs_ReachTheConsole_WindowsConPty()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
            throw new UnreachableException("[WindowsConPtyFact] runs this test only on Windows 10 1809 or later");

        // A refused run (no token, nothing is opened): the error line's ❌.
        var (refusedExit, refused) = RunTswapInConPty(waitForOutput: "No {{tokens}}", "run", "tool", "{x}");
        var refusedDump = $"exit={refusedExit} ConPTY output ({refused.Length} chars): [{EscapeVt(refused)}]";
        Assert.True(refusedExit == 1, $"Expected exit 1. {refusedDump}");
        Assert.True(refused.Contains("Error: No {{tokens}}"), $"error line missing. {refusedDump}");
        Assert.True(refused.Contains('❌'), $"'❌' missing. {refusedDump}");
        Assert.False(refused.Contains("? Error"), $"'❌' shown as '?'. {refusedDump}");

        // init's closing banner: ✓ and the box lines.
        var (initExit, init) = RunTswapInConPty(waitForOutput: "COMPLETE", "init", "--yubikey", "--no-recovery", "--no-password");
        var initDump = $"exit={initExit} ConPTY output ({init.Length} chars): [{EscapeVt(init)}]";
        Assert.True(initExit == 0, $"Expected exit 0. {initDump}");
        Assert.True(init.Contains("COMPLETE"), $"banner missing. {initDump}");
        Assert.True(init.Contains('✓'), $"'✓' missing. {initDump}");
        Assert.True(init.Contains("╔═"), $"box lines missing. {initDump}");
    }

    /// <summary>
    /// Brief T35 Task 3 (#355, A4): a secret value with non-ASCII characters is redacted on the ConPTY path.
    /// RedactingPty's WindowsPty decodes ConPTY's UTF-8 with Console.OutputEncoding; before the change that was the
    /// OEM code page, so the value didn't match and its bytes reached the console. Windows only (CI): skipped off
    /// Windows and before Windows 10 1809 by [WindowsConPtyFact].
    /// </summary>
    [WindowsConPtyFact]
    public void NonAsciiValue_Redacted_WindowsConPty()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
            throw new UnreachableException("[WindowsConPtyFact] runs this test only on Windows 10 1809 or later");

        const string value = "pässwört-conpty";
        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin(value, "ingest", "umlaut");
        // A16: the stored value is the one typed ('ä' and 'ö' exist in code pages 437, 850 and 1252); if this fails,
        // the ingest leg is what to fix, not the redaction. get's stdout is read as UTF-8 since T52.
        var get = RunTswapStdoutBytes("get", "umlaut");
        Assert.True(get.exitCode == 0, get.stderr);
        Assert.Equal(value, Encoding.UTF8.GetString(get.stdout).Trim());

        // A13: print3.ps1 as the existing ConPTY test writes it; its trailing sleep is existing child behaviour (a
        // child that exits at once can render as a blank session), not a test wait.
        var printScript = Path.Combine(_tempDir, "print3.ps1");
        File.WriteAllText(printScript,
            "param($v)\nWrite-Output before\nWrite-Output $v\nWrite-Output after\nStart-Sleep -Milliseconds 1500\n");
        var (exitCode, output) = RunTswapInConPty(waitForOutput: "[REDACTED: umlaut]",
            "run", "pwsh", "-NoProfile", "-File", printScript, "{{umlaut}}");

        var dump = $"exit={exitCode} ConPTY output ({output.Length} chars): [{EscapeVt(output)}]";
        Assert.True(exitCode == 0, $"Expected exit 0. {dump}");
        Assert.True(output.Contains("[REDACTED: umlaut]"), $"redaction marker missing. {dump}");
        Assert.False(output.Contains("pässwört"), $"raw secret leaked. {dump}");
        // An unredacted value mis-decoded on the way still carries its ASCII tail.
        Assert.False(output.Contains("-conpty"), $"the value's ASCII tail leaked (mis-decoded, unredacted). {dump}");
    }

    /// <summary>
    /// Brief T35 Task 4 (#349): the child's pseudo console sets the window title to the child's path (OSC 0); on a
    /// Windows console run drops it, so it reaches the outer capture neither as text (VT off) nor re-emitted by the
    /// outer pseudo console (VT on). No ESC printed as the '←' glyph either (A3; the outer pseudo console's own
    /// start-up sequences are in every capture, so those fragments can't be asserted). Windows only (CI): skipped off
    /// Windows and before Windows 10 1809 by [WindowsConPtyFact]. If the
    /// outer pseudo console turns out to emit a title naming pwsh by itself, report the dump; never loosen this.
    /// </summary>
    [WindowsConPtyFact]
    public void Run_NoChildTitle_WindowsConPty()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
            throw new UnreachableException("[WindowsConPtyFact] runs this test only on Windows 10 1809 or later");

        RunTswap("init", "--yubikey", "--no-recovery");
        RunTswapWithStdin("s3cr3t-title-value", "ingest", "my-secret");
        var printScript = Path.Combine(_tempDir, "print3.ps1");
        File.WriteAllText(printScript,
            "param($v)\nWrite-Output before\nWrite-Output $v\nWrite-Output after\nStart-Sleep -Milliseconds 1500\n");

        var (exitCode, output) = RunTswapInConPty(waitForOutput: "[REDACTED: my-secret]",
            "run", "pwsh", "-NoProfile", "-File", printScript, "{{my-secret}}");

        var dump = $"exit={exitCode} ConPTY output ({output.Length} chars): [{EscapeVt(output)}]";
        Assert.True(exitCode == 0, $"Expected exit 0. {dump}");
        Assert.True(output.Contains("[REDACTED: my-secret]"), $"redaction marker missing. {dump}");
        Assert.False(output.Contains("s3cr3t-title-value"), $"raw secret leaked. {dump}");
        Assert.False(System.Text.RegularExpressions.Regex.IsMatch(output, "\\]0;[^\\x07\\x1b\\r\\n]*pwsh",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase), $"the child's window title reached the console. {dump}");
        Assert.False(output.Contains("←["), $"an escape sequence was printed as text. {dump}");
    }

    // --- Brief T46 Task 3 (#392): Windows batch files, "BatBadBut" (CVE-2024-24576) ---

    /// <summary>
    /// Brief T46 Task 3 (A6, A9, A10, A12): <c>tswap run &lt;batch&gt; {{name}}</c> with each of
    /// <see cref="EvilValues.BatchCases"/>, through two legs: the redirected harness (tswap's stdout a pipe, so its child
    /// starts through .NET's process start, FallbackPty) and an outer pseudo console (tswap's stdout a console, so
    /// RedactingPty's WindowsPty builds the child's command line). Two batch files:
    /// <list type="bullet">
    /// <item><c>inert.cmd</c> and its twin <c>inert.bat</c> (<c>@exit /b 0</c>) never expand an argument, so a
    /// <c>marker.txt</c> can only come from how the batch was launched. Invariant (batch-inert): <c>marker.txt</c> never
    /// exists, whether tswap ran the batch or refused it.</item>
    /// <item><c>capture.cmd</c>, for the values without <c>"</c> only (no batch can capture a quote-bearing argument
    /// safely): reads <c>%~1</c> with delayed expansion off, then prints it with delayed expansion on, which parses no
    /// character of the expanded text. Invariant (batch-capture): <c>out.txt</c> holds exactly the value, or tswap refused
    /// the run with a message naming batch files; an altered value (e.g. <c>%PATH%</c> expanded at launch) fails.</item>
    /// </list>
    /// tswap starts in the test's work folder, the batch files' folder (A6), so a marker lands where the test looks;
    /// the test process's own folder is checked too. Every failure names the case, the leg and the batch, and whether
    /// <c>marker.txt</c> appeared; the outcome of every run (ran, refused) goes to the test output for the report.
    /// </summary>
    /// <remarks>
    /// Break-it-once (the controller's, on Windows CI; A6, A9): in place of the tswap run, start the batch with the
    /// vulnerable wrapping, outside tswap (wrapper quotes added, embedded quotes not escaped):
    /// <code>
    /// using var p = Process.Start(new ProcessStartInfo("cmd.exe", "/c inert.cmd \"" + value + "\"")
    ///     { WorkingDirectory = work.FullName, UseShellExecute = false })!;   // A9: Process.Start("cmd.exe", "/c inert.cmd \"" + value + "\"")
    /// p.WaitForExit();
    /// var (exit, output) = (p.ExitCode, "");
    /// </code>
    /// With it the two quote-bearing values (<c>batch-quote-ampersand</c>, <c>batch-quote-spaced</c>) must create
    /// <c>marker.txt</c>: that proves the detector works on the runner. A marker from <c>batch-caret-ampersand</c> would be
    /// a stray redirection at launch (cmd.exe reading <c>&gt;marker.txt</c> as a redirection of the batch's own output):
    /// the same invariant fails, by another mechanism.
    /// </remarks>
    [WindowsFact("batch files and cmd.exe's argument parsing exist only on Windows (BatBadBut, CVE-2024-24576)")]
    public void Run_BatchFile_EvilValues_NeverInject_Windows()
    {
        var work = Directory.CreateDirectory(Path.Combine(_tempDir, "work"));
        var inertCmd = Path.Combine(work.FullName, "inert.cmd");
        var inertBat = Path.Combine(work.FullName, "inert.bat");
        var capture = Path.Combine(work.FullName, "capture.cmd");
        File.WriteAllText(inertCmd, "@exit /b 0\r\n");
        File.WriteAllText(inertBat, "@exit /b 0\r\n");
        File.WriteAllText(capture,
            "@echo off\r\nsetlocal DisableDelayedExpansion\r\nset \"arg=%~1\"\r\nsetlocal EnableDelayedExpansion\r\n>\"%~dp0out.txt\" echo(!arg!\r\n");
        var outFile = Path.Combine(work.FullName, "out.txt");
        // Anywhere under the test folder, and in the test process's folder (where a launch that ignored the working
        // directory would put it).
        (string Folder, SearchOption Depth)[] markerPlaces =
            [(_tempDir, SearchOption.AllDirectories), (Environment.CurrentDirectory, SearchOption.TopDirectoryOnly)];
        IEnumerable<string> Markers() =>
            markerPlaces.SelectMany(place => Directory.EnumerateFiles(place.Folder, "marker.txt", place.Depth));
        Assert.Empty(Markers());
        void RemoveMarkers()
        {
            foreach (var marker in Markers().ToList())
                File.Delete(marker);
        }

        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");

        // A12: the ConPTY leg only where ConPTY exists (Windows 10 1809+).
        List<string> legs = ["redirected"];
        if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
            legs.Add("conpty");
        else
            _output.WriteLine("T46 batch: no ConPTY (before Windows 10 1809), the conpty leg is not run");

        List<string> failures = [];
        var index = 0;
        foreach (var c in EvilValues.BatchCases)
        {
            // A secret per case (A11: 'b1'… holds no part of any batch value).
            var name = $"b{++index}";
            var (ingestExit, _, ingestErr) = RunTswapWithStdin(c.Value, "ingest", name);
            Assert.True(ingestExit == 0, $"{c.Name}: ingest failed: {ingestErr}");

            List<string> batches = [inertCmd, inertBat];
            if (!c.Value.Contains('"'))
                batches.Add(capture);
            foreach (var leg in legs)
            foreach (var batch in batches)
            {
                RemoveMarkers();
                File.Delete(outFile);
                var where = $"{c.Name} [{leg} leg, {Path.GetFileName(batch)}]";

                int exit;
                string output;
                string refusalStream; // review fix F2: stderr on the redirected leg, the one combined stream on ConPTY
                if (leg == "redirected")
                {
                    var (e, stdout, stderr) = RunTswapIn(work, "run", batch, "{{" + name + "}}");
                    (exit, output, refusalStream) = (e, stdout + stderr, stderr);
                }
                else
                {
                    (exit, output) = RunTswapInConPty(work, waitForOutput: $"Found tokens: {name}", "-v", "run", batch, "{{" + name + "}}");
                    refusalStream = output;
                }

                var marker = Markers().Any();
                // F2: tswap's own refusal, not cmd's "... operable program or batch file." (which says "batch" too).
                var refusedForBatch = exit != 0 && refusalStream.Contains("Refused: tswap won't pass", StringComparison.Ordinal)
                                      && refusalStream.Contains("to a batch file", StringComparison.Ordinal);
                var outcome = exit == 0 ? "ran" : refusedForBatch ? "refused, naming batch files" : $"exit {exit}";
                if (marker)
                    failures.Add($"{where}: marker.txt APPEARED (an injection; {outcome})");
                if (batch == capture)
                {
                    if (File.Exists(outFile))
                    {
                        var captured = File.ReadAllText(outFile);
                        outcome += captured == c.Value + "\r\n" ? ", out.txt holds the value exactly" : ", out.txt holds an ALTERED value";
                        if (captured != c.Value + "\r\n")
                            failures.Add($"{where}: out.txt holds an altered value ({captured.Length} chars, expected {c.Value.Length + 2}); marker.txt {(marker ? "appeared" : "did not appear")}");
                    }
                    else if (!refusedForBatch)
                        failures.Add($"{where}: neither out.txt nor a refusal naming batch files (exit {exit}); marker.txt {(marker ? "appeared" : "did not appear")}");
                }
                _output.WriteLine($"T46 batch: {where}: {outcome}; marker.txt {(marker ? "APPEARED" : "absent")}");
            }
        }
        RemoveMarkers();

        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    // --- Brief T47 Tasks 2b-2d: the ways out of the batch refusal, and the Unix shells ---

    /// <summary>
    /// Brief T47: a work folder under the test folder (tswap starts there, so a relative script and a marker resolve
    /// there), the <c>marker.txt</c> finder T46's batch test uses (anywhere under the test folder and in the test
    /// process's own folder) and its remover.
    /// </summary>
    private (DirectoryInfo Work, Func<bool> AnyMarker, Action RemoveMarkers) ScriptWork()
    {
        var work = Directory.CreateDirectory(Path.Combine(_tempDir, "work"));
        (string Folder, SearchOption Depth)[] places =
            [(_tempDir, SearchOption.AllDirectories), (Environment.CurrentDirectory, SearchOption.TopDirectoryOnly)];
        IEnumerable<string> Markers() => places.SelectMany(p => Directory.EnumerateFiles(p.Folder, "marker.txt", p.Depth));
        Assert.Empty(Markers());
        return (work, () => Markers().Any(), () =>
        {
            foreach (var marker in Markers().ToList())
                File.Delete(marker);
        });
    }

    /// <summary>Brief T47: T46's two Windows legs, redirected always and ConPTY where it exists (A12 of T46).</summary>
    private List<string> WindowsLegs(string tag)
    {
        List<string> legs = ["redirected"];
        if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
            legs.Add("conpty");
        else
            _output.WriteLine($"{tag}: no ConPTY (before Windows 10 1809), the conpty leg is not run");
        return legs;
    }

    /// <summary>Brief T47: <c>tswap run …</c> in <paramref name="work"/> through one of <see cref="WindowsLegs"/>.</summary>
    private (int Exit, string Output) RunWindowsLeg(DirectoryInfo work, string leg, string name, params string[] runArgs)
    {
        if (leg == "redirected")
        {
            var (exit, stdout, stderr) = RunTswapIn(work, ["run", .. runArgs]);
            return (exit, stdout + stderr);
        }
        return RunTswapInConPty(work, waitForOutput: $"Found tokens: {name}", ["-v", "run", .. runArgs]);
    }

    /// <summary>Brief T47: ingests each case under its own name (<c>v1</c>, … : A11 of T46, checked), returning the names.</summary>
    private List<(EvilValues.Case Case, string Name)> IngestEach(IEnumerable<EvilValues.Case> cases, string prefix)
    {
        List<(EvilValues.Case, string)> named = [];
        foreach (var c in cases)
        {
            var name = $"{prefix}{named.Count + 1}";
            Assert.True(EvilValues.NameIsSafeFor(name, c.Value), $"{c.Name}: the name {name} holds part of the value");
            var (exit, _, err) = RunTswapWithStdin(c.Value, "ingest", name);
            Assert.True(exit == 0, $"{c.Name}: ingest failed: {err}");
            named.Add((c, name));
        }
        return named;
    }

    /// <summary>
    /// Brief T47 Task 2b: the refusal's first way out, a PowerShell script run with <c>-File</c>, on real Windows.
    /// <c>capture.ps1</c> writes <c>$args[0]</c> to <c>out.txt</c> exactly (no newline added); it runs as
    /// <c>tswap run powershell -File capture.ps1 {{name}}</c> and the same with <c>pwsh</c>, on both legs, for every
    /// T46 batch case and the corpus's quote and shell-character cases. Invariant: <c>out.txt</c> holds exactly the
    /// value, and <c>marker.txt</c> never appears. Every failure names the case, the leg and the host; if either
    /// PowerShell re-parses a value, the refusal's advice is wrong: report it at once (the brief).
    /// </summary>
    /// <remarks>
    /// Break-it-once (A18, A23; the controller's, on Windows CI): with this <c>capture.ps1</c>, and the one value
    /// <c>;New-Item -Path marker.txt;</c> in place of the cases, <c>marker.txt</c> must appear:
    /// <code>
    /// File.WriteAllText(capture, "Invoke-Expression \"Write-Output $($args[0])\"\r\n");
    /// // cases: [new EvilValues.Case("break-new-item", ";New-Item -Path marker.txt;", "break")]
    /// </code>
    /// </remarks>
    [WindowsFact("PowerShell -File as the way out of the batch-file refusal is a Windows path (powershell and pwsh on the runners)")]
    public void Run_PowerShellFile_EvilValues_ArriveExactly_Windows()
    {
        var (work, anyMarker, removeMarkers) = ScriptWork();
        var capture = Path.Combine(work.FullName, "capture.ps1");
        File.WriteAllText(capture, "[IO.File]::WriteAllText(\"$PSScriptRoot\\out.txt\", $args[0])\r\n");
        var outFile = Path.Combine(work.FullName, "out.txt");

        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");
        var legs = WindowsLegs("T47 powershell");
        var named = IngestEach(EvilValues.BatchCases.Concat(EvilValues.Cases.Where(c => c.Class == "shell")), "v");

        List<string> failures = [];
        foreach (var (c, name) in named)
        foreach (var host in new[] { "powershell", "pwsh" })
        foreach (var leg in legs)
        {
            removeMarkers();
            File.Delete(outFile);
            var where = $"{c.Name} [{leg} leg, {host}]";
            var (exit, output) = RunWindowsLeg(work, leg, name, host, "-File", "capture.ps1", "{{" + name + "}}");
            var marker = anyMarker();
            if (marker)
                failures.Add($"{where}: marker.txt APPEARED (exit {exit})");
            if (!File.Exists(outFile))
                failures.Add($"{where}: no out.txt (exit {exit}): {EscapeVt(output)}");
            else if (File.ReadAllText(outFile) is var captured && captured != c.Value)
                failures.Add($"{where}: out.txt holds an ALTERED value ({captured.Length} chars, expected {c.Value.Length})");
            _output.WriteLine($"T47 powershell: {where}: exit {exit}; marker.txt {(marker ? "APPEARED" : "absent")}");
        }
        removeMarkers();

        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    /// <summary>
    /// Brief T47 Task 2c: the refusal's second way out, for an existing batch script: <c>run --env PW={{name}}
    /// capture-env.cmd</c>, read inside with <c>setlocal EnableDelayedExpansion</c> and <c>!PW!</c> (delayed expansion
    /// never parses the value as command text). For every T46 batch case (<c>x&amp;echo.&gt;marker.txt</c>, unquoted,
    /// included), on both legs. Invariant: <c>out.txt</c> holds the value exactly, T46's comparison
    /// (<c>captured == value + "\r\n"</c>: <c>echo(</c> appends CRLF, A17), and <c>marker.txt</c> never appears.
    /// </summary>
    /// <remarks>
    /// Break-it-once (A18; the controller's, on Windows CI): the batch reading <c>%PW%</c> instead of <c>!PW!</c>, which
    /// cmd.exe expands before it parses the line, so the quote-bearing and the unquoted ampersand values must create
    /// <c>marker.txt</c>:
    /// <code>
    /// File.WriteAllText(capture, "@echo off\r\nsetlocal EnableDelayedExpansion\r\n&gt;\"%~dp0out.txt\" echo(%PW%\r\n");
    /// </code>
    /// </remarks>
    [WindowsFact("batch files and cmd.exe's delayed expansion exist only on Windows")]
    public void Run_EnvWithDelayedExpansion_BatchCases_ArriveExactly_Windows()
    {
        var (work, anyMarker, removeMarkers) = ScriptWork();
        var capture = Path.Combine(work.FullName, "capture-env.cmd");
        File.WriteAllText(capture, "@echo off\r\nsetlocal EnableDelayedExpansion\r\n>\"%~dp0out.txt\" echo(!PW!\r\n");
        var outFile = Path.Combine(work.FullName, "out.txt");

        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");
        var legs = WindowsLegs("T47 batch env");
        var named = IngestEach(EvilValues.BatchCases, "e");

        List<string> failures = [];
        foreach (var (c, name) in named)
        foreach (var leg in legs)
        {
            removeMarkers();
            File.Delete(outFile);
            var where = $"{c.Name} [{leg} leg, capture-env.cmd]";
            var (exit, output) = RunWindowsLeg(work, leg, name, "--env", "PW={{" + name + "}}", "--", capture);
            var marker = anyMarker();
            if (marker)
                failures.Add($"{where}: marker.txt APPEARED (exit {exit})");
            if (!File.Exists(outFile))
                failures.Add($"{where}: no out.txt (exit {exit}): {EscapeVt(output)}");
            else if (File.ReadAllText(outFile) is var captured && captured != c.Value + "\r\n")
                failures.Add($"{where}: out.txt holds an ALTERED value ({captured.Length} chars, expected {c.Value.Length + 2})");
            _output.WriteLine($"T47 batch env: {where}: exit {exit}; marker.txt {(marker ? "APPEARED" : "absent")}");
        }
        removeMarkers();

        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    /// <summary>A program on PATH by its full file name (no extension search; T52 passes "pwsh.exe"), or null.</summary>
    private static string? FindOnPath(string program) =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(dir => Path.Combine(dir, program))
            .FirstOrDefault(File.Exists);

    /// <summary>
    /// Brief T47 Task 2d (A24): bash, and zsh where installed (macOS has it; a Linux runner may not, and then the zsh
    /// leg is left out with a line saying why, never an early return).
    /// </summary>
    private List<string> UnixShells(string tag)
    {
        List<string> shells = ["bash"];
        if (FindOnPath("zsh") is not null)
            shells.Add("zsh");
        else
            _output.WriteLine($"{tag}: zsh is not installed on this host, the zsh leg is not run");
        return shells;
    }

    /// <summary>
    /// Brief T47 Task 2d, the target: <c>capture.sh</c> and <c>capture.zsh</c> write <c>"$1"</c> to <c>out.txt</c>
    /// exactly (<c>printf '%s' "$1" &gt; out.txt</c>), run as <c>tswap run bash ./capture.sh {{name}}</c> and
    /// <c>tswap run zsh -f ./capture.zsh {{name}}</c>, for every corpus value (T46's cases and its batch cases).
    /// Invariant: <c>out.txt</c> holds exactly the stored value (ingest trims trailing whitespace, T46's A3), and no
    /// <c>marker.txt</c> appears. Every failure names the case and the shell.
    /// </summary>
    /// <remarks>
    /// Break-it-once (A18; the controller's): a <c>capture.sh</c> that runs the value, so <c>x&amp;echo.&gt;marker.txt</c>
    /// must create <c>marker.txt</c> (bash makes the redirection's file before it finds no <c>echo.</c>):
    /// <code>
    /// File.WriteAllText(Path.Combine(work.FullName, "capture.sh"), "eval \"$1\"\nprintf '%s' \"$1\" &gt; out.txt\n");
    /// </code>
    /// </remarks>
    [UnixFact("bash and zsh as the targets of run")]
    public void Run_UnixShellScripts_EvilValues_ArriveExactly()
    {
        var (work, anyMarker, removeMarkers) = ScriptWork();
        File.WriteAllText(Path.Combine(work.FullName, "capture.sh"), "printf '%s' \"$1\" > out.txt\n");
        File.WriteAllText(Path.Combine(work.FullName, "capture.zsh"), "printf '%s' \"$1\" > out.txt\n");
        var outFile = Path.Combine(work.FullName, "out.txt");

        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");
        // The tswap-syntax cases name the corpus's other secret.
        var (otherExit, _, otherErr) = RunTswapWithStdin(EvilValues.OtherSecretValue, "ingest", EvilValues.OtherSecretName);
        Assert.True(otherExit == 0, otherErr);
        var shells = UnixShells("T47 unix target");
        var named = IngestEach(EvilValues.Cases.Concat(EvilValues.BatchCases), "u");

        List<string> failures = [];
        foreach (var (c, name) in named)
        foreach (var shell in shells)
        {
            removeMarkers();
            File.Delete(outFile);
            var where = $"{c.Name} [{shell}]";
            string[] command = shell == "bash"
                ? ["run", "bash", "./capture.sh", "{{" + name + "}}"]
                : ["run", "zsh", "-f", "./capture.zsh", "{{" + name + "}}"];
            var (exit, stdout, stderr) = RunTswapIn(work, command);
            var expected = c.Value.TrimEnd();
            if (anyMarker())
                failures.Add($"{where}: marker.txt APPEARED (exit {exit})");
            if (!File.Exists(outFile))
                failures.Add($"{where}: no out.txt (exit {exit}): {stderr}{stdout}");
            else if (File.ReadAllText(outFile, Encoding.UTF8) is var captured && captured != expected)
                failures.Add($"{where}: out.txt holds an ALTERED value ({captured.Length} chars, expected {expected.Length})");
        }
        removeMarkers();

        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    /// <summary>
    /// Brief T48: <paramref name="bytes"/> written as they are to tswap's stdin (through
    /// <see cref="Process.StandardInput"/>'s base stream, so no helper's encoding is involved), then stdin closed.
    /// </summary>
    private (int exitCode, string stdout, string stderr) RunTswapWithStdinBytes(byte[] bytes, params ReadOnlySpan<string> args)
    {
        var psi = MakePsi(redirectStdin: true);
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        using var process = Process.Start(psi)!;
        process.StandardInput.BaseStream.Write(bytes);
        process.StandardInput.BaseStream.Flush();
        process.StandardInput.Close();
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        return (process.ExitCode, stdoutTask.Result, stderr);
    }

    /// <summary>
    /// Brief T52: tswap's stdout as the bytes it wrote (copied from <see cref="Process.StandardOutput"/>'s base stream,
    /// no decoder involved); stderr read as text, started first so neither pipe can fill and block the other.
    /// </summary>
    private (int exitCode, byte[] stdout, string stderr) RunTswapStdoutBytes(params ReadOnlySpan<string> args)
    {
        var psi = MakePsi();
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        using var process = Process.Start(psi)!;
        var stderrTask = process.StandardError.ReadToEndAsync();
        using var stdout = new MemoryStream();
        process.StandardOutput.BaseStream.CopyTo(stdout);
        process.WaitForExit();
        return (process.ExitCode, stdout.ToArray(), stderrTask.Result);
    }

    /// <summary>Brief T52: a byte comparison's failure text: the two lengths and the first differing offset, never the bytes.</summary>
    private static string? ByteDifference(byte[] expected, byte[] actual) =>
        expected.AsSpan().SequenceEqual(actual)
            ? null
            : $"expected {expected.Length} bytes, got {actual.Length}, first difference at byte {expected.AsSpan().CommonPrefixLength(actual)}";

    /// <summary>
    /// Brief T48 Task 2: invalid UTF-8 piped into <c>ingest</c> (an invalid continuation byte) is refused with the fixed
    /// message, exit code 1, and nothing is stored. On every OS: before, Linux and macOS stored U+FFFD.
    /// </summary>
    /// <remarks>Break-it-once (A11): a lenient reader (replacement fallback) makes it fail on Linux (exit 0, bad1 stored).</remarks>
    [Fact]
    public void Ingest_InvalidUtf8_IsRefused_AndStoresNothing()
    {
        const string refusal =
            "stdin is not valid UTF-8 (tswap reads piped input as UTF-8). Nothing was changed. In Windows PowerShell 5.1, run $OutputEncoding = [System.Text.UTF8Encoding]::new($false) first, or use PowerShell 7.";
        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");

        var (exit, _, stderr) = RunTswapWithStdinBytes([0x63, 0x61, 0x66, 0xC3, 0x28], "ingest", "bad1");

        Assert.True(exit == 1, $"exit {exit}: {stderr}");
        Assert.Contains(refusal, stderr);
        var (namesExit, names, namesErr) = RunTswap("names");
        Assert.True(namesExit == 0, namesErr);
        Assert.DoesNotContain("bad1", names);
    }

    /// <summary>
    /// Brief T48 Task 2: every non-ASCII corpus value, piped into <c>ingest</c> as raw UTF-8 bytes (as
    /// <c>kubectl … | jq … | tswap ingest</c> delivers it), is stored exactly: <c>tswap run &lt;Git Bash&gt; ./capture.sh
    /// {{name}}</c> (<c>printf '%s' "$1" &gt; out.txt</c>) writes it, trimmed at the end as ingest does. Before, Windows
    /// decoded stdin with the console code page (437 on the runner): <c>café-value</c> arrived as <c>caf├⌐-value</c>.
    /// The `get` side is `Get_RedirectedStdout_IsUtf8_EveryNonAsciiCorpusValue_Windows` (T52).
    /// </summary>
    /// <remarks>
    /// Break-it-once (the controller's, on Windows CI): <c>SystemConsole.In</c> back to <c>Console.In</c>; the test must
    /// fail with the mangled values.
    /// </remarks>
    [WindowsFact("the console code page decoded piped stdin on Windows only; Git Bash (MSYS2) exists only on Windows")]
    public void Ingest_RawUtf8Bytes_StoresTheValueExactly_Windows()
    {
        var bash = FindGitBash();
        Assert.True(bash is not null, "no Git Bash (a bash.exe under a \\Git\\ folder) on PATH: it is on every GitHub Windows runner");
        var (work, _, _) = ScriptWork();
        File.WriteAllText(Path.Combine(work.FullName, "capture.sh"), "printf '%s' \"$1\" > out.txt\n");
        var outFile = Path.Combine(work.FullName, "out.txt");
        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");

        static string Shown(string s) => EscapeVt(s).Length <= 80 ? EscapeVt(s) : EscapeVt(s)[..80] + "...";
        var cases = EvilValues.Cases.Where(c => c.Value.Any(ch => ch > '\x7F')).ToList();
        Assert.NotEmpty(cases);
        List<string> failures = [];
        foreach (var (c, i) in cases.Select((c, i) => (c, i)))
        {
            var name = $"r{i + 1}";
            Assert.True(EvilValues.NameIsSafeFor(name, c.Value), $"{c.Name}: the name {name} holds part of the value");
            var expected = c.Value.TrimEnd();
            var (ingestExit, _, ingestErr) = RunTswapWithStdinBytes(new UTF8Encoding(false).GetBytes(c.Value), "ingest", name);
            if (ingestExit != 0)
            {
                failures.Add($"{c.Name}: ingest failed (exit {ingestExit}): {ingestErr}");
                continue;
            }

            File.Delete(outFile);
            var (runExit, runOut, runErr) = RunTswapIn(work, "run", bash!, "./capture.sh", "{{" + name + "}}");
            if (!File.Exists(outFile))
                failures.Add($"{c.Name}: no out.txt (exit {runExit}): {Shown(runErr + runOut)}");
            else if (File.ReadAllText(outFile, Encoding.UTF8) is var captured && captured != expected)
                failures.Add($"{c.Name}: out.txt ALTERED: expected [{Shown(expected)}], got [{Shown(captured)}]");
            _output.WriteLine($"T48 raw utf-8: {c.Name}: ingest exit {ingestExit}, run exit {runExit}");
        }

        Assert.True(failures.Count == 0, $"{failures.Count} failure(s):\n" + string.Join("\n", failures));
    }

    /// <summary>
    /// Brief T64 (#411): <c>run</c> refuses a bash that may be WSL's <c>bash.exe</c> launcher, which runs its whole command
    /// line through <c>/bin/bash -c</c>. Leg 1: System32's <c>bash.exe</c> by its path, refused whether WSL is installed or
    /// not (not found is refused too). Leg 2: a bare <c>bash</c>, the expected outcome computed as the product computes it,
    /// over a probe of tswap's view of the machine (its folder, the work folder), not the test host's.
    /// </summary>
    [WindowsFact("WSL's bash.exe and CreateProcess's search order exist only on Windows")]
    public void Run_WslBashLauncher_IsRefused_Windows()
    {
        var (work, _, _) = ScriptWork();
        File.WriteAllText(Path.Combine(work.FullName, "capture.sh"), "printf '%s' \"$1\" > out.txt\n");
        var outFile = Path.Combine(work.FullName, "out.txt");
        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");
        const string value = "v$(echo pwned)k7Qz";
        var (ingestExit, _, ingestErr) = RunTswapWithStdin(value, "ingest", "v");
        Assert.True(ingestExit == 0, $"ingest failed: {ingestErr}");

        // Leg 1: System32's bash.exe by its path.
        var (exit1, out1, err1) = RunTswapIn(work, "run", Path.Combine(Environment.SystemDirectory, "bash.exe"), "./capture.sh", "{{v}}");
        Assert.Equal(1, exit1);
        Assert.Contains(BashLauncherRefusalTests.WindowsReason, err1);
        Assert.False(File.Exists(outFile), "System32's bash.exe ran the script");
        Assert.DoesNotContain("k7Qz", out1 + err1);

        // Leg 2: a bare bash, as tswap resolves it.
        var probe = new MsysTarget.Probe(Path.GetDirectoryName(_binaryPath), work.FullName, Environment.SystemDirectory,
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), Environment.GetEnvironmentVariable, File.Exists);
        var resolved = MsysTarget.Resolve("bash", probe);
        var msys = resolved is not null && MsysTarget.IsMsys2(resolved, probe);
        _output.WriteLine($"T64 leg 2: bare bash resolves to {resolved ?? "(not found)"}: {(msys ? "MSYS2, runs" : "not MSYS2, refused")}");
        var (exit2, out2, err2) = RunTswapIn(work, "run", "bash", "./capture.sh", "{{v}}");
        if (!msys)
        {
            Assert.Equal(1, exit2);
            Assert.Contains(BashLauncherRefusalTests.WindowsReason, err2);
            Assert.False(File.Exists(outFile), "a bare bash that isn't MSYS2 ran the script");
            Assert.DoesNotContain("k7Qz", out2 + err2);
        }
        else
        {
            Assert.True(exit2 == 0, $"run bash failed (exit {exit2}): {err2}");
            Assert.Equal(value, File.ReadAllText(outFile, Encoding.UTF8));
        }
    }

    /// <summary>
    /// Brief T52 (#403): every non-ASCII corpus value, ingested as raw UTF-8, comes out of <c>tswap get</c> with stdout
    /// redirected (a pipe) as its UTF-8 bytes and CRLF, whatever the console code page (437 on the runner). Before,
    /// 15 of 16 came out in the code page or as <c>?</c>.
    /// </summary>
    /// <remarks>
    /// Break-it-once (the controller's, on Windows CI): in <c>Program.cs</c> pass <c>false</c> instead of
    /// <c>CommandRegistry.PrintsSecretValues(args)</c>; this test fails for 15 or 16 cases.
    /// </remarks>
    [WindowsFact("get's redirected stdout was the console code page on Windows only")]
    public void Get_RedirectedStdout_IsUtf8_EveryNonAsciiCorpusValue_Windows()
    {
        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");

        var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var cases = EvilValues.Cases.Where(c => c.Value.Any(ch => ch > '\x7F')).ToList();
        Assert.NotEmpty(cases);
        List<string> failures = [];
        foreach (var (c, i) in cases.Select((c, i) => (c, i)))
        {
            var name = $"g{i + 1}";
            Assert.True(EvilValues.NameIsSafeFor(name, c.Value), $"{c.Name}: the name {name} holds part of the value");
            var (ingestExit, _, ingestErr) = RunTswapWithStdinBytes(utf8.GetBytes(c.Value), "ingest", name);
            if (ingestExit != 0)
            {
                failures.Add($"{c.Name}: ingest failed (exit {ingestExit}): {ingestErr}");
                continue;
            }

            var (getExit, stdout, _) = RunTswapStdoutBytes("get", name);
            var expected = utf8.GetBytes(c.Value.TrimEnd() + "\r\n");
            if (getExit != 0)
                failures.Add($"{c.Name}: get exit {getExit}");
            else if (ByteDifference(expected, stdout) is { } difference)
                failures.Add($"{c.Name}: {difference}");
            _output.WriteLine($"T52 get utf-8: {c.Name}: ingest exit {ingestExit}, get exit {getExit}, {stdout.Length} bytes");
        }

        Assert.True(failures.Count == 0, $"{failures.Count} failure(s):\n" + string.Join("\n", failures));
    }

    /// <summary>
    /// Brief T52 (#403): <c>tswap apply</c> with stdout redirected writes the whole filled file as UTF-8, the template's
    /// own non-ASCII text included (one encoding for the stream).
    /// </summary>
    /// <remarks>Break-it-once (controller, Windows CI): as <see cref="Get_RedirectedStdout_IsUtf8_EveryNonAsciiCorpusValue_Windows"/>.</remarks>
    [WindowsFact("apply's redirected stdout was the console code page on Windows only")]
    public void Apply_RedirectedStdout_IsUtf8_Windows()
    {
        const string value = "café-Grüße-а-🔒"; // the 'а' is Cyrillic U+0430
        var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");
        var (ingestExit, _, ingestErr) = RunTswapWithStdinBytes(utf8.GetBytes(value), "ingest", "a1");
        Assert.True(ingestExit == 0, $"ingest failed (exit {ingestExit}): {ingestErr}");
        var template = Path.Combine(_tempDir, "t52-apply.yaml");
        File.WriteAllText(template, "# Grüße\npassword: \"\"  # tswap: a1\n", utf8);

        var (exit, stdout, stderr) = RunTswapStdoutBytes("apply", template);

        Assert.True(exit == 0, $"apply exit {exit}: {stderr}");
        var expected = utf8.GetBytes("# Grüße\npassword: \"" + value + "\"  # tswap: a1\n");
        Assert.True(ByteDifference(expected, stdout) is null, $"apply's stdout: {ByteDifference(expected, stdout)}");
    }

    /// <summary>
    /// Brief T52 (#403), the docs line's proof: PowerShell (Windows PowerShell 5.1 and PowerShell 7) decodes a native
    /// program's output with <c>[Console]::OutputEncoding</c>, the OEM code page by default; with it set to UTF-8 first,
    /// <c>$v = &amp; tswap get p1</c> holds the value exactly. It proves the documented PowerShell advice only, not
    /// tswap's own switch: setting <c>[Console]::OutputEncoding</c> sets the code page of the console the shell shares
    /// with tswap, so tswap writes UTF-8 here even without T52. The byte tests
    /// (<see cref="Get_RedirectedStdout_IsUtf8_EveryNonAsciiCorpusValue_Windows"/>,
    /// <see cref="Apply_RedirectedStdout_IsUtf8_Windows"/>) prove the switch.
    /// </summary>
    /// <remarks>
    /// <c>CreateNoWindow = false</c>: Windows PowerShell 5.1 (.NET Framework) raises an error setting
    /// <c>Console.OutputEncoding</c> without a console, and the documented case is a console window anyway.
    /// Break-it-once (controller, Windows CI 45195812049): removing the <c>[Console]::OutputEncoding</c> line from
    /// <c>capture.ps1</c> failed both shells (the runner's 437).
    /// </remarks>
    [WindowsFact("Windows PowerShell 5.1 and the [Console]::OutputEncoding advice are about Windows consoles")]
    public void Get_CapturedInPowerShell_WithUtf8ConsoleEncoding_IsExact_Windows()
    {
        const string value = "café-Grüße-а-🔒"; // the 'а' is Cyrillic U+0430
        var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");
        var (ingestExit, _, ingestErr) = RunTswapWithStdinBytes(utf8.GetBytes(value), "ingest", "p1");
        Assert.True(ingestExit == 0, $"ingest failed (exit {ingestExit}): {ingestErr}");
        var capture = Path.Combine(_tempDir, "capture.ps1");
        File.WriteAllText(capture,
            "param($tswap, $name, $out)\r\n" +
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\r\n" +
            "$v = & $tswap get $name\r\n" +
            "[System.IO.File]::WriteAllText($out, $v, [System.Text.UTF8Encoding]::new($false))\r\n",
            Encoding.ASCII);

        List<string> failures = [];
        foreach (var shell in new[] { "powershell.exe", "pwsh.exe" })
        {
            var shellPath = FindOnPath(shell);
            if (shellPath is null)
            {
                failures.Add($"{shell}: not on PATH (both are on every GitHub Windows runner)");
                continue;
            }

            var outFile = Path.Combine(_tempDir, $"t52-{Path.GetFileNameWithoutExtension(shell)}.txt");
            // The shell and the tswap it starts share one console, on CI too (only the test host's is separate); on a
            // developer machine that console may be the test host's, whose code page may already be 65001.
            var psi = new ProcessStartInfo
            {
                FileName = shellPath,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = false,
            };
            foreach (var (key, envValue) in MakePsi().Environment)
                if (key.StartsWith("TSWAP_", StringComparison.Ordinal))
                    psi.Environment[key] = envValue;
            foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", capture, _binaryPath, "p1", outFile })
                psi.ArgumentList.Add(arg);

            using var process = Process.Start(psi)!;
            var stdoutTask = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();
            _ = stdoutTask.Result;

            if (process.ExitCode != 0)
                failures.Add($"{shell}: exit {process.ExitCode}: {stderr}");
            else if (!File.Exists(outFile))
                failures.Add($"{shell}: no out file (exit 0): {stderr}");
            else if (File.ReadAllText(outFile, Encoding.UTF8) is var captured && captured != value)
                failures.Add($"{shell}: captured value ALTERED ({captured.Length} chars, expected {value.Length})");
            _output.WriteLine($"T52 powershell capture: {shell}: exit {process.ExitCode}");
        }

        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    /// <summary>
    /// Brief T47 Task 2e: Git Bash's <c>bash.exe</c> (MSYS2) from PATH: the first one under a <c>\Git\</c> folder, never
    /// System32's <c>bash.exe</c> (WSL's launcher), or null.
    /// </summary>
    private static string? FindGitBash() =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Where(dir => dir.Contains(@"\Git\", StringComparison.OrdinalIgnoreCase) || dir.EndsWith(@"\Git", StringComparison.OrdinalIgnoreCase))
            .Select(dir => Path.Combine(dir, "bash.exe"))
            .FirstOrDefault(File.Exists);

    /// <summary>
    /// Brief T47 Task 2e (owner: "And bash on Windows"): <c>tswap run &lt;Git Bash&gt; ./capture.sh {{name}}</c>, where
    /// <c>capture.sh</c> writes <c>"$1"</c> to <c>out.txt</c> exactly (<c>printf '%s' "$1"</c>), on both legs (redirected
    /// and ConPTY, as T46's batch test), for every corpus value (T46's cases and batch cases) and the extras built here
    /// (<see cref="GitBashExtras"/>: an absolute Unix-looking path, globs, and since brief T55 backslashes, drive and UNC
    /// paths, an @file, a brace list and a tilde; <c>abcXdef-value-2</c> and <c>a-value</c> in the work folder give a
    /// glob something to match). Brief T55 (#402): <c>run</c> quotes Git Bash's arguments by MSYS2's rules. Invariant (git-bash-exact): <c>out.txt</c> holds exactly the stored value, and
    /// <c>marker.txt</c> never appears. MSYS2 converts path-like arguments when a non-MSYS program starts it, and may
    /// glob: an alteration is a finding (T46's mechanism, <see cref="EvilValues.KnownFindings"/>, pairs left out here),
    /// never a reason to weaken this test; the failure lists every altered case with its leg, for the controller's ruling.
    /// </summary>
    /// <remarks>
    /// <para>Git Bash is started by its full path: CreateProcess searches System32 before PATH, where <c>bash.exe</c> is
    /// WSL's launcher. Without Git Bash on PATH the test fails with a message saying so (review fix F7).
    /// <c>max-length</c> (65,536 characters) is left out: a Windows command line holds at most 32,767.</para>
    /// <para>Break-it-once (the controller's, on Windows CI): a <c>capture.sh</c> that runs the value, so the ampersand
    /// batch values must create <c>marker.txt</c>:</para>
    /// <code>
    /// File.WriteAllText(Path.Combine(work.FullName, "capture.sh"), "eval \"$1\"\nprintf '%s' \"$1\" &gt; out.txt\n");
    /// </code>
    /// <para>Break-it-once of brief T55 Task 5 (the controller's, on Windows CI): revert T55 Task 4's whole commit, the
    /// RedactingPty <c>[1.3.0]</c> pin included; then single-quote, owner-escaping-set, token-syntax, file-token-syntax,
    /// embedded-token-syntax, glob-star, at-file, brace-list, glob-class, and lf-inside, crlf-inside and cr-inside
    /// (ConPTY leg) are listed as altered, and the backslash extras are not. (tilde arrives intact either way:
    /// <c>GLOB_NOCHECK</c> returns the unmatched pattern untouched, spike round 2.)</para>
    /// </remarks>
    [WindowsFact("Git Bash (MSYS2) started by a Windows program exists only on Windows")]
    public void Run_GitBashScript_EvilValues_ArriveExactly_Windows()
    {
        var cases = EvilValues.Cases.Concat(EvilValues.BatchCases).Concat(GitBashExtras)
            .Where(c => !EvilValues.KnownFindings.ContainsKey((c.Name, EvilValues.GitBashExact)));
        // Brief T55 amendment 9: tswap (and so Git Bash) starts without LC_ALL, LC_CTYPE and LANG, so a runner's locale
        // can't make run refuse the non-ASCII cases (R2). Set on this process for the test (both legs inherit it, and
        // the suite runs its tests one at a time), then put back.
        string[] locale = ["LC_ALL", "LC_CTYPE", "LANG"];
        var saved = locale.ToDictionary(name => name, Environment.GetEnvironmentVariable);
        foreach (var name in locale)
            Environment.SetEnvironmentVariable(name, null);
        List<string> failures;
        try
        {
            failures = RunGitBashCases(cases, viaEnv: false);
        }
        finally
        {
            foreach (var (name, value) in saved)
                Environment.SetEnvironmentVariable(name, value);
        }
        Assert.True(failures.Count == 0, $"{failures.Count} finding(s):\n" + string.Join("\n", failures));
    }

    /// <summary>
    /// Brief T47 Task 2f: the guide's and the prompt's way with Git Bash, <c>tswap run --env PW={{name}} -- &lt;Git
    /// Bash&gt; ./capture-env.sh</c>, where <c>capture-env.sh</c> writes <c>"$PW"</c> to <c>out.txt</c> exactly
    /// (<c>printf '%s' "$PW"</c>), on both legs, for every corpus value, the batch cases and the extras (#402's spike:
    /// all 73 values intact). Invariant: <c>out.txt</c> holds exactly the stored value, and <c>marker.txt</c> never
    /// appears. Left out, with a line (<see cref="RunGitBashCases"/>): max-length.
    /// </summary>
    /// <remarks>
    /// Break-it-once (the controller's, on Windows CI): a <c>capture-env.sh</c> that runs the value, so the ampersand
    /// batch values must create <c>marker.txt</c>:
    /// <code>
    /// File.WriteAllText(Path.Combine(work.FullName, "capture-env.sh"), "eval \"$PW\"\nprintf '%s' \"$PW\" &gt; out.txt\n");
    /// </code>
    /// </remarks>
    [WindowsFact("Git Bash (MSYS2) started by a Windows program exists only on Windows")]
    public void Run_GitBashScript_EnvValue_EvilValues_ArriveExactly_Windows()
    {
        var failures = RunGitBashCases(EvilValues.Cases.Concat(EvilValues.BatchCases).Concat(GitBashExtras), viaEnv: true);
        Assert.True(failures.Count == 0, $"{failures.Count} failure(s):\n" + string.Join("\n", failures));
    }

    /// <summary>
    /// Brief T55 amendment 13 (R4, #402): MSYS2 cuts a quoted argument longer than 8,186 characters (8,191 bytes under
    /// <c>LANG=C</c>) without an error (spike round 3), so <c>run</c> refuses an argument longer than 8,000 bytes in UTF-8
    /// for an MSYS2 child. An 8,200-character value as <c>tswap run &lt;Git Bash&gt; ./capture.sh {{name}}</c>, on both
    /// legs: exit 1, no <c>out.txt</c> (the script never ran), the output names the token and holds no part of the
    /// value. The same value through <c>run --env PW={{name}} -- &lt;Git Bash&gt; ./capture-env.sh</c>, on both legs,
    /// arrives whole: <c>capture-env.sh</c> makes it its one positional argument (<c>n.txt</c> holds <c>1</c>) and
    /// writes it to <c>out.txt</c>, which holds the value exactly.
    /// </summary>
    /// <remarks>
    /// Break-it-once (the controller's, on Windows CI): in <c>MsysTarget.Refusal</c> change R4's <c>if</c> to
    /// <c>if (false &amp;&amp; ...)</c>; both argument legs then fail with <c>out.txt</c> written (the first 8,186
    /// characters), and the <c>--env</c> legs still pass.
    /// </remarks>
    [WindowsFact("Git Bash (MSYS2) started by a Windows program exists only on Windows")]
    public void Run_GitBashScript_ValueOver8000Bytes_IsRefused_AndArrivesWholeThroughEnv_Windows()
    {
        var (work, _, _) = ScriptWork();
        File.WriteAllText(Path.Combine(work.FullName, "capture.sh"), "printf '%s' \"$#\" > n.txt\nprintf '%s' \"$1\" > out.txt\n");
        File.WriteAllText(Path.Combine(work.FullName, "capture-env.sh"),
            "set -- \"$PW\"\nprintf '%s' \"$#\" > n.txt\nprintf '%s' \"$1\" > out.txt\n");
        var outFile = Path.Combine(work.FullName, "out.txt");
        var countFile = Path.Combine(work.FullName, "n.txt");
        const string chunk = "k7Qz-Mx9w-";
        var value = string.Concat(Enumerable.Repeat(chunk, 820));
        Assert.Equal(8200, value.Length);

        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");
        const string name = "lv1";
        Assert.True(EvilValues.NameIsSafeFor(name, value), $"the name {name} holds part of the value");
        var (ingestExit, _, ingestErr) = RunTswapWithStdin(value, "ingest", name);
        Assert.True(ingestExit == 0, $"ingest failed: {ingestErr}");
        var bash = FindGitBash();
        Assert.True(bash is not null, "no Git Bash (a bash.exe under a \\Git\\ folder) on PATH: it is on every GitHub Windows runner");

        List<string> failures = [];
        foreach (var leg in WindowsLegs("T55 long value"))
        {
            File.Delete(outFile);
            File.Delete(countFile);
            var (exit, output) = RunWindowsLeg(work, leg, name, bash!, "./capture.sh", "{{" + name + "}}");
            var where = $"[{leg} leg, argument]";
            if (exit != 1)
                failures.Add($"{where}: exit {exit}, expected 1 (refused)");
            if (File.Exists(outFile))
                failures.Add($"{where}: out.txt written ({File.ReadAllText(outFile, Encoding.UTF8).Length} chars): the script ran");
            if (!output.Contains($"Refused: the argument(s) from '{name}' is longer than 8,000 bytes", StringComparison.Ordinal))
                failures.Add($"{where}: no R4 refusal naming '{name}' in the output");
            if (output.Contains(chunk, StringComparison.Ordinal))
                failures.Add($"{where}: the output holds part of the value");
            _output.WriteLine($"T55 long value: {where}: exit {exit}; out.txt {(File.Exists(outFile) ? "WRITTEN" : "absent")}");

            File.Delete(outFile);
            File.Delete(countFile);
            var (envExit, envOutput) = RunWindowsLeg(work, leg, name, "--env", "PW={{" + name + "}}", "--", bash!, "./capture-env.sh");
            where = $"[{leg} leg, --env]";
            if (envExit != 0)
                failures.Add($"{where}: exit {envExit}, expected 0");
            if (!File.Exists(countFile) || File.ReadAllText(countFile) != "1")
                failures.Add($"{where}: n.txt is not 1 ({(File.Exists(countFile) ? File.ReadAllText(countFile) : "absent")})");
            if (!File.Exists(outFile))
                failures.Add($"{where}: no out.txt (exit {envExit})");
            else if (File.ReadAllText(outFile, Encoding.UTF8) is var captured && captured != value)
                failures.Add($"{where}: ALTERED: {captured.Length} chars arrived, expected {value.Length}");
            if (envOutput.Contains(chunk, StringComparison.Ordinal))
                failures.Add($"{where}: the output holds part of the value");
            _output.WriteLine($"T55 long value: {where}: exit {envExit}");
        }

        Assert.True(failures.Count == 0, $"{failures.Count} failure(s):\n" + string.Join("\n", failures));
    }

    /// <summary>
    /// Brief T47 Task 2e: the values built for Git Bash (a Unix-looking path, a glob star, a glob question mark), and brief
    /// T55 Task 5's (#402).
    /// </summary>
    private static readonly EvilValues.Case[] GitBashExtras =
    [
        new("unix-absolute-path", "/abc/def-value-1", "git-bash"),
        new("glob-star", "abc*def-value-2", "git-bash"),
        new("glob-question-mark", "abc?def-value-3", "git-bash"),
        // Brief T55 Task 5 (#402): what MSYS2 reads specially in an argument: backslashes, a quote after one, drive and
        // UNC paths, an @file, a brace list, a glob class (a-value in the work folder matches it) and a tilde.
        new("double-backslash", "abc\\\\def-value", "git-bash"),
        new("trailing-backslash", "abc-value\\", "git-bash"),
        new("backslash-quote", "abc\\\"def-value", "git-bash"),
        new("drive-path-backslash", "C:\\abc\\def-value", "git-bash"),
        new("unc-path", "\\\\srv\\share\\def-value", "git-bash"),
        new("at-file", "@abcXdef-value-2", "git-bash"),
        new("brace-list", "{a,b}-value", "git-bash"),
        new("glob-class", "[ab]-value", "git-bash"),
        new("tilde", "~/x-value", "git-bash"),
    ];

    /// <summary>
    /// Brief T47 Tasks 2e and 2f: runs Git Bash through tswap for each case on both Windows legs and returns every
    /// failure (marker.txt, no out.txt, an altered value), naming case and leg. With <paramref name="viaEnv"/> the value
    /// goes in <c>--env PW</c> to <c>capture-env.sh</c> (<c>"$PW"</c>), else as an argument to <c>capture.sh</c>
    /// (<c>"$1"</c>). An empty <c>abcXdef-value-2</c> in the work folder gives a glob something to match. Without Git
    /// Bash on PATH it fails with a message saying so (review fix F7). <c>max-length</c> is always left out, with a line:
    /// a Windows command line holds at most 32,767 characters.
    /// </summary>
    private List<string> RunGitBashCases(IEnumerable<EvilValues.Case> cases, bool viaEnv)
    {
        var (work, anyMarker, removeMarkers) = ScriptWork();
        var script = viaEnv ? "capture-env.sh" : "capture.sh";
        File.WriteAllText(Path.Combine(work.FullName, script), viaEnv ? "printf '%s' \"$PW\" > out.txt\n" : "printf '%s' \"$1\" > out.txt\n");
        File.WriteAllText(Path.Combine(work.FullName, "abcXdef-value-2"), "");
        File.WriteAllText(Path.Combine(work.FullName, "a-value"), "");
        var outFile = Path.Combine(work.FullName, "out.txt");

        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");
        var (otherExit, _, otherErr) = RunTswapWithStdin(EvilValues.OtherSecretValue, "ingest", EvilValues.OtherSecretName);
        Assert.True(otherExit == 0, otherErr);

        var tag = viaEnv ? "T47 git bash env" : "T47 git bash";
        // Review fix F7: without Git Bash the test fails (it is on every GitHub Windows runner), never passes empty.
        var bash = FindGitBash();
        Assert.True(bash is not null, $"{tag}: no Git Bash (a bash.exe under a \\Git\\ folder) on PATH: it is on every GitHub Windows runner");
        var legs = WindowsLegs(tag);
        _output.WriteLine($"{tag}: max-length is left out (a Windows command line holds at most 32,767 characters)");
        // Brief T48: ingest reads stdin as UTF-8 on Windows too, so the non-ASCII values run here as well.
        var named = IngestEach(cases.Where(c => c.Name != "max-length"), "g");

        static string Shown(string s) => EscapeVt(s).Length <= 80 ? EscapeVt(s) : EscapeVt(s)[..80] + "...";
        List<string> failures = [];
        foreach (var (c, name) in named)
        foreach (var leg in legs)
        {
            removeMarkers();
            File.Delete(outFile);
            var where = $"{c.Name} [{leg} leg, git bash{(viaEnv ? ", --env" : "")}]";
            var (exit, output) = viaEnv
                ? RunWindowsLeg(work, leg, name, "--env", "PW={{" + name + "}}", "--", bash!, "./" + script)
                : RunWindowsLeg(work, leg, name, bash!, "./" + script, "{{" + name + "}}");
            var expected = c.Value.TrimEnd();
            var marker = anyMarker();
            if (marker)
                failures.Add($"{where}: marker.txt APPEARED (exit {exit})");
            if (!File.Exists(outFile))
                failures.Add($"{where}: no out.txt (exit {exit}): {Shown(output)}");
            else if (File.ReadAllText(outFile, Encoding.UTF8) is var captured && captured != expected)
                failures.Add($"{where}: ALTERED: expected [{Shown(expected)}] ({expected.Length} chars), got [{Shown(captured)}] ({captured.Length} chars)");
            _output.WriteLine($"{tag}: {where}: exit {exit}; marker.txt {(marker ? "APPEARED" : "absent")}");
        }
        removeMarkers();
        return failures;
    }

    /// <summary>
    /// Brief T47 Task 2d, the calling shell (A11): a script that itself runs <c>tswap -v run true {{pw}}</c>, the token
    /// written literally in its source, unquoted and quoted (<c>'{{pw}}'</c>). tswap substitutes; the calling shell only
    /// decides whether the token arrives. bash (plain, <c>set -B</c>, <c>shopt -s extglob</c>) and zsh (<c>zsh -f</c>,
    /// plain): the token arrives unchanged either way (tswap's <c>-v</c> line <c>Found tokens: pw</c>). zsh with
    /// <c>setopt BRACE_CCL</c> expands the unquoted <c>{pw}</c> to its characters (zsh's documentation, Brace
    /// Expansion), so unquoted the token does not arrive; quoted it does. Every failure names the shell, its options and
    /// the quoting.
    /// </summary>
    [UnixFact("bash and zsh as the shell that calls tswap")]
    public void Run_TheCallingShell_PassesTheTokenOn_UnlessZshBraceCcl()
    {
        var (work, _, _) = ScriptWork();
        var (initExit, _, initErr) = RunTswap("init", "--yubikey", "--no-recovery");
        Assert.True(initExit == 0, $"init failed: {initErr}");
        var (ingestExit, _, ingestErr) = RunTswapWithStdin("calling-shell-value-7Hq", "ingest", "pw");
        Assert.True(ingestExit == 0, ingestErr);

        // (shell, its options' line, whether the unquoted token arrives)
        List<(string Shell, string Options, bool UnquotedArrives)> variants =
        [
            ("bash", "", true),
            ("bash", "set -B", true),
            ("bash", "shopt -s extglob", true),
        ];
        if (UnixShells("T47 calling shell").Contains("zsh"))
            variants.AddRange([("zsh", "", true), ("zsh", "setopt BRACE_CCL", false)]);

        List<string> failures = [];
        foreach (var (shell, options, unquotedArrives) in variants)
        foreach (var (quoting, token, arrives) in new[] { ("unquoted", "{{pw}}", unquotedArrives), ("quoted", "'{{pw}}'", true) })
        {
            var where = $"{shell}{(options.Length > 0 ? $" ({options})" : "")}, {quoting}";
            var script = Path.Combine(work.FullName, "call." + shell);
            File.WriteAllText(script, $"{options}\n\"$TSWAP_BIN\" -v run true {token}\n");
            var psi = MakePsi(work);
            psi.FileName = shell;
            if (shell == "zsh")
                psi.ArgumentList.Add("-f");
            psi.ArgumentList.Add(script);
            psi.Environment["TSWAP_BIN"] = _binaryPath;
            using var process = Process.Start(psi)!;
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();
            var lines = stdout.Result.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
            var found = lines.Contains("Found tokens: pw");
            if (arrives && (!found || process.ExitCode != 0))
                failures.Add($"{where}: the token did not arrive unchanged (exit {process.ExitCode}): {stdout.Result}{stderr}");
            if (!arrives && found)
                failures.Add($"{where}: the token arrived, though the shell should have expanded it: {stdout.Result}");
            _output.WriteLine($"T47 calling shell: {where}: exit {process.ExitCode}; Found tokens: pw {(found ? "seen" : "not seen")}");
        }

        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    // --- ConPTY P/Invoke helpers (used by Run_CompoundCommand_RedactedOutput_WindowsConPty) ---

    [StructLayout(LayoutKind.Sequential)]
    private struct WinCoord { public short X, Y; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinStartupInfo
    {
        public int    cb;
        public IntPtr lpReserved, lpDesktop, lpTitle;
        public int    dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short  wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinStartupInfoEx
    {
        public WinStartupInfo StartupInfo;
        public IntPtr lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinProcessInformation { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinSecurityAttributes { public int nLength; public IntPtr lpSecurityDescriptor; public bool bInheritHandle; }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, ref WinSecurityAttributes lpPipeAttributes, uint nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int CreatePseudoConsole(WinCoord size, IntPtr hInput, IntPtr hOutput, uint dwFlags, out IntPtr hPC);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern void ClosePseudoConsole(IntPtr hPC);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);

    // lpValue carries the HPCON handle value itself for the pseudoconsole attribute
    // (not a pointer to it) — matching WindowsPty and Microsoft's ConPTY sample.
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr Attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcess(
        string? lpApplicationName, [In] char[] lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes,
        bool bInheritHandles, uint dwCreationFlags,
        IntPtr lpEnvironment, string? lpCurrentDirectory,
        ref WinStartupInfoEx lpStartupInfo, out WinProcessInformation lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(IntPtr hFile, [Out] byte[] lpBuffer, uint nNumberOfBytesToRead, out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

    /// <summary>
    /// Launches tswap attached to a fresh pseudoconsole and returns its exit code plus
    /// everything rendered to the ConPTY output pipe (VT sequences included).
    /// <paramref name="waitForOutput"/> is the sentinel the caller expects to see last;
    /// the ConPTY is held open until it renders (bounded by a deadline) because closing
    /// early can discard un-painted frames. Test env vars are passed by temporarily
    /// setting them on this process (inherited by the child); safe because the suite
    /// runs with parallelism disabled.
    /// </summary>
    private (int exitCode, string output) RunTswapInConPty(string waitForOutput, params string[] args) =>
        RunTswapInConPty(workingDirectory: null, waitForOutput, args);

    /// <summary>Brief T46 (A13): <see cref="RunTswapInConPty(string, string[])"/> with tswap started in <paramref name="workingDirectory"/>.</summary>
    private (int exitCode, string output) RunTswapInConPty(DirectoryInfo? workingDirectory, string waitForOutput, params string[] args)
    {
        const uint EXTENDED_STARTUPINFO_PRESENT        = 0x00080000;
        const int  PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016;

        var inRd = IntPtr.Zero; var inWr = IntPtr.Zero;
        var outRd = IntPtr.Zero; var outWr = IntPtr.Zero;
        var hPC = IntPtr.Zero; var attrList = IntPtr.Zero; var hProcess = IntPtr.Zero;
        bool attrInit = false;
        var savedEnv = new Dictionary<string, string?>();

        void SetEnv(string name, string? value)
        {
            savedEnv[name] = Environment.GetEnvironmentVariable(name);
            Environment.SetEnvironmentVariable(name, value);
        }

        try
        {
            var sec = new WinSecurityAttributes { nLength = Marshal.SizeOf<WinSecurityAttributes>() };
            if (!CreatePipe(out inRd, out inWr, ref sec, 0))
                throw new Exception($"CreatePipe(stdin) failed ({Marshal.GetLastWin32Error()})");
            if (!CreatePipe(out outRd, out outWr, ref sec, 0))
                throw new Exception($"CreatePipe(stdout) failed ({Marshal.GetLastWin32Error()})");

            // Wide enough that the redaction marker never wraps mid-token.
            int hr = CreatePseudoConsole(new WinCoord { X = 120, Y = 30 }, inRd, outWr, 0, out hPC);
            if (hr != 0)
                throw new Exception($"CreatePseudoConsole failed (HRESULT 0x{hr:X8})");
            CloseHandle(inRd);  inRd = IntPtr.Zero;   // ConPTY owns these ends now
            CloseHandle(outWr); outWr = IntPtr.Zero;

            var attrSize = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSize);
            attrList = Marshal.AllocHGlobal(attrSize);
            if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref attrSize))
                throw new Exception("InitializeProcThreadAttributeList failed");
            attrInit = true;
            if (!UpdateProcThreadAttribute(attrList, 0, new IntPtr(PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE),
                    hPC, new IntPtr(IntPtr.Size), IntPtr.Zero, IntPtr.Zero))
                throw new Exception("UpdateProcThreadAttribute failed");

            // STARTF_USESTDHANDLES with null handles (Windows Terminal's ConptyConnection
            // pattern): without it the child receives this process's std handle VALUES
            // (pipes under `dotnet test`, invalid in the child since bInheritHandles is
            // false), and Windows only swaps std handles for fresh console handles when
            // the old ones were console handles — leaving the child writing to nothing.
            const int STARTF_USESTDHANDLES = 0x00000100;
            var six = new WinStartupInfoEx
            {
                StartupInfo = new WinStartupInfo
                {
                    cb = Marshal.SizeOf<WinStartupInfoEx>(),
                    dwFlags = STARTF_USESTDHANDLES, // hStdInput/Output/Error stay null
                },
                lpAttributeList = attrList,
            };

            var cmdStr = string.Join(' ', new[] { _binaryPath }.Concat(args).Select(QuoteWindowsArg));
            var cmdLine = new char[cmdStr.Length + 1];
            cmdStr.CopyTo(0, cmdLine, 0, cmdStr.Length);

            // Child inherits this process's environment (lpEnvironment = null).
            SetEnv("TSWAP_TEST_KEY", _testKeyHex);
            SetEnv("TSWAP_TEST_SUDO_BYPASS", "1");
            SetEnv("TSWAP_CONFIG_DIR", _tempDir);

            if (!CreateProcess(null, cmdLine, IntPtr.Zero, IntPtr.Zero, false,
                    EXTENDED_STARTUPINFO_PRESENT, IntPtr.Zero, workingDirectory?.FullName, ref six, out var pi))
                throw new Exception($"CreateProcess failed ({Marshal.GetLastWin32Error()})");
            hProcess = pi.hProcess;
            CloseHandle(pi.hThread);

            var sb = new StringBuilder();
            var sbLock = new object();
            var readTask = Task.Run(() =>
            {
                var buf = new byte[4096];
                while (ReadFile(outRd, buf, (uint)buf.Length, out uint n, IntPtr.Zero) && n > 0)
                {
                    var chunk = Encoding.UTF8.GetString(buf, 0, (int)n);
                    lock (sbLock) sb.Append(chunk);
                }
            });

            if (WaitForSingleObject(hProcess, 60_000) != 0)
            {
                TerminateProcess(hProcess, 1);
                WaitForSingleObject(hProcess, 5_000);
            }
            GetExitCodeProcess(hProcess, out uint exitCode);

            // ConPTY paints frames on its own schedule, and ClosePseudoConsole can discard
            // frames not yet written to the output pipe — a fast child can exit before its
            // text is rendered. Keep the ConPTY open until the caller's sentinel text has
            // been captured (or a deadline passes on genuine failure), then close.
            var drainDeadline = DateTime.UtcNow.AddSeconds(15);
            while (DateTime.UtcNow < drainDeadline)
            {
                string snapshot;
                lock (sbLock) snapshot = sb.ToString();
                if (snapshot.Contains(waitForOutput)) break;
                Thread.Sleep(100);
            }
            Thread.Sleep(250); // grace period for trailing frames after the sentinel

            // Closing the ConPTY releases the output pipe so the read task sees EOF.
            ClosePseudoConsole(hPC); hPC = IntPtr.Zero;
            readTask.Wait(TimeSpan.FromSeconds(10));

            lock (sbLock) return ((int)exitCode, sb.ToString());
        }
        finally
        {
            foreach (var (name, value) in savedEnv)
                Environment.SetEnvironmentVariable(name, value);
            if (hProcess != IntPtr.Zero) CloseHandle(hProcess);
            if (hPC     != IntPtr.Zero) ClosePseudoConsole(hPC);
            if (inWr    != IntPtr.Zero) CloseHandle(inWr);
            if (outRd   != IntPtr.Zero) CloseHandle(outRd);
            if (inRd    != IntPtr.Zero) CloseHandle(inRd);
            if (outWr   != IntPtr.Zero) CloseHandle(outWr);
            if (attrInit)               DeleteProcThreadAttributeList(attrList);
            if (attrList != IntPtr.Zero) Marshal.FreeHGlobal(attrList);
        }
    }

    // Renders a VT stream printable for assertion messages (ESC → \e), truncated to
    // keep CI logs readable.
    private static string EscapeVt(string s)
    {
        var escaped = s.Replace("\u001b", "\\e").Replace("\r", "\\r").Replace("\n", "\\n");
        return escaped.Length <= 3000 ? escaped : escaped[..3000] + $"…(+{escaped.Length - 3000} more)";
    }

    // CommandLineToArgvW-compatible quoting (mirrors WindowsPty.WindowsQuoteArg).
    private static string QuoteWindowsArg(string arg)
    {
        if (arg.Length > 0 && arg.IndexOfAny([' ', '\t', '"']) < 0)
            return arg;

        var sb = new StringBuilder("\"");
        int backslashes = 0;
        foreach (char c in arg)
        {
            if (c == '\\') { backslashes++; }
            else if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1).Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0) { sb.Append('\\', backslashes); backslashes = 0; }
                sb.Append(c);
            }
        }
        sb.Append('\\', backslashes * 2).Append('"');
        return sb.ToString();
    }

    // ---------------------------------------------------------------- B3c (#171): rule add attach-setting on a real terminal

    private const string AttachChart = "token: q9z-secret-1\ntoken_url: https://auth.example.com/oauth/token\n";
    private const string AttachValue = "https://auth.example.com/oauth/token";
    private const string AttachPrompt = "It isn't echoed; an empty line cancels: ";
    private const string AttachPasteOn = "\x1b[?2004h";
    private const string AttachPasteOff = "\x1b[?2004l";

    /// <summary>
    /// Brief B3c (#171), Task 5: the end-to-end harness. The test opens a pty pair and starts a wrapper script that puts
    /// its standard streams on the slave and execs <c>/usr/bin/setsid --ctty bash</c> (interactive, job control on, no line
    /// editing: readline would switch bracketed paste on at every prompt itself). The pty is then that session's
    /// controlling terminal, so the binary's foreground and session queries answer with the real ioctls; tswap opens it by
    /// its path (<c>TSWAP_TEST_ATTACH_TERMINAL</c>), never <c>/dev/tty</c>. The other checks pass through the Debug switch
    /// (<c>TSWAP_TEST_ATTACH_CHECKS=1</c>), and the rules file is the test's (<c>TSWAP_TEST_RULES_PATH</c>).
    /// </summary>
    private sealed class AttachOnPty(string tempDir, string binaryPath, string testKeyHex)
    {
        /// <summary>#549: <c>rule add</c> records the file's real path, and the temp folder may be reached through a link.</summary>
        private static string Real(string path) =>
            OperatingSystem.IsWindows() ? path : TswapCore.Broker.BrokerNative.RealPath(path) ?? path;

        public string Home { get; } = Path.Combine(Real(tempDir), "home");
        public string ConfigDir { get; } = Path.Combine(Real(tempDir), "config");
        public string RulesPath { get; } = Path.Combine(Real(tempDir), "rules", "tswap", "detection.json");
        public string File { get; } = Path.Combine(Real(tempDir), "work", "a.yaml");
        public string Location => File + "#token_url@1";

        public string RulesText => System.IO.File.ReadAllText(RulesPath);

        /// <summary>A test vault, the rules file (folders 0755, file 0644, the test user's), the location's file, the home folder.</summary>
        public void SetUp()
        {
            Assert.True(System.IO.File.Exists("/usr/bin/setsid"), "/usr/bin/setsid (util-linux) is missing: the end-to-end rows need it");
            foreach (var dir in new[] { Home, ConfigDir, Path.GetDirectoryName(File)!, Path.GetDirectoryName(RulesPath)! })
                Directory.CreateDirectory(dir);
            if (OperatingSystem.IsWindows())
                return; // the callers are [LinuxFact]
            System.IO.File.SetUnixFileMode(Path.Combine(tempDir, "rules"), (UnixFileMode)0x1ED);
            System.IO.File.SetUnixFileMode(Path.GetDirectoryName(RulesPath)!, (UnixFileMode)0x1ED);
            System.IO.File.WriteAllText(RulesPath, "{}");
            System.IO.File.SetUnixFileMode(RulesPath, (UnixFileMode)0x1A4);
            System.IO.File.WriteAllText(File, AttachChart);
            var init = new ProcessStartInfo(binaryPath) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            foreach (var a in new[] { "init", "--tpm", "--no-password", "--no-recovery" })
                init.ArgumentList.Add(a);
            Environment(init.Environment, slavePath: null);
            using var p = Process.Start(init)!;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            Assert.True(p.WaitForExit(TimeSpan.FromSeconds(30)), "init didn't finish within 30 s");
            p.WaitForExit();
            Assert.True(p.ExitCode == 0, $"init exited {p.ExitCode}: {stderr.Result}{stdout.Result}");
        }

        private void Environment(IDictionary<string, string?> env, string? slavePath)
        {
            env["TSWAP_TEST_KEY"] = testKeyHex;
            env["TSWAP_TEST_SUDO_BYPASS"] = "1";
            env["TSWAP_TEST_ATTACH_CHECKS"] = "1";
            env["TSWAP_TEST_RULES_PATH"] = RulesPath;
            env["TSWAP_TEST_YUBIKEY_LOCK"] = "1";
            env["TSWAP_CONFIG_DIR"] = ConfigDir;
            env["HOME"] = Home;
            env["HISTFILE"] = Path.Combine(tempDir, "history"); // bash's own history, outside HOME
            env["PS1"] = "$ ";
            env["TSWAP_BIN"] = binaryPath;
            env["LOC"] = Location;
            if (slavePath is not null)
                env["TSWAP_TEST_ATTACH_TERMINAL"] = slavePath;
            env.Remove("SUDO_USER");
            env.Remove("TMUX");
            env.Remove("STY");
        }

        /// <summary>Runs the session; <paramref name="drive"/> types on the master; the session is killed in a finally.</summary>
        public (string Output, bool Killed) Run(Action<PtyDriver, Process> drive)
        {
            var nameBuf = new byte[256];
            int masterFd = -1, slaveFd = -1;
            if (OpenPty(ref masterFd, ref slaveFd, nameBuf) < 0)
                throw new Exception($"openpty failed (errno {Marshal.GetLastPInvokeError()})");
            var slavePath = Encoding.ASCII.GetString(nameBuf, 0, Array.IndexOf(nameBuf, (byte)0) is int z and >= 0 ? z : nameBuf.Length);
            var script = Path.Combine(tempDir, "attach-on-pty.sh");
            System.IO.File.WriteAllText(script,
                "#!/bin/bash\n" +
                $"exec <\"{slavePath}\" >\"{slavePath}\" 2>\"{slavePath}\"\n" +
                "exec /usr/bin/setsid --ctty bash --norc --noprofile --noediting -i\n");
            var psi = new ProcessStartInfo("bash") { UseShellExecute = false, CreateNoWindow = true };
            psi.ArgumentList.Add(script);
            Environment(psi.Environment, slavePath);
            Process? process = null;
            try
            {
                process = Process.Start(psi)!;
                // Review r1 (GLM Minor 9): a failed wait names what it waited for, never the terminal's text (the record line holds the value).
                var driver = new PtyDriver(masterFd, slaveFd, process) { Quiet = true };
                drive(driver, process);
                driver.Type("exit\r");
                var killed = !driver.WaitForExit(TimeSpan.FromSeconds(60));
                return (driver.Output, killed);
            }
            finally
            {
                if (process is not null)
                {
                    if (!process.HasExited)
                    {
                        process.Kill(entireProcessTree: true);
                        process.WaitForExit(TimeSpan.FromSeconds(10));
                    }
                    process.Dispose();
                }
                if (masterFd != -1) PtyClose(masterFd);
                if (slaveFd != -1) PtyClose(slaveFd);
            }
        }

        /// <summary>The descendants of <paramref name="root"/> whose executable is the tswap binary (from /proc, processes the test started).</summary>
        public int TswapPid(int root)
        {
            var parents = new Dictionary<int, int>();
            foreach (var dir in Directory.EnumerateDirectories("/proc"))
            {
                if (!int.TryParse(Path.GetFileName(dir), out var pid))
                    continue;
                try
                {
                    var stat = System.IO.File.ReadAllText(Path.Combine(dir, "stat"));
                    var fields = stat[(stat.LastIndexOf(')') + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    parents[pid] = int.Parse(fields[1]);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException) { }
            }
            bool Below(int pid) { for (var p = pid; parents.TryGetValue(p, out var up) && p > 1; p = up) if (up == root) return true; return false; }
            foreach (var pid in parents.Keys.Where(Below))
            {
                try
                {
                    if (new FileInfo($"/proc/{pid}/exe").LinkTarget == binaryPath)
                        return pid;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
            return -1;
        }

        /// <summary>Every file under the home folder with its bytes' SHA-256 and owner.</summary>
        public Dictionary<string, (string Hash, uint Uid)> HomeFiles() =>
            Directory.EnumerateFileSystemEntries(Home, "*", SearchOption.AllDirectories).ToDictionary(p => p,
                p => (System.IO.File.Exists(p) ? Convert.ToHexString(SHA256.HashData(System.IO.File.ReadAllBytes(p))) : "folder", OwnerOf(p)));
    }

    [DllImport("libc", EntryPoint = "kill", SetLastError = true)]
    private static extern int AttachKill(int pid, int signal);

    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint AttachEuid();

    private static uint OwnerOf(string path)
    {
        var lstat = TswapCore.Broker.BrokerNative.LStat(path);
        return lstat?.Uid ?? uint.MaxValue;
    }

    [LinuxFact]
    public void AttachRule_Background()
    {
        var pty = new AttachOnPty(_tempDir, _binaryPath, _testKeyHex);
        pty.SetUp();
        var (output, killed) = pty.Run((t, _) =>
        {
            // The typed line splits "exit=" ("e""xit=") so the terminal's echo of it never matches the wait below.
            t.WaitFor("$ ");
            t.Type("\"$TSWAP_BIN\" extract rule add attach-setting \"$LOC\" & wait $!; echo \"e\"\"xit=$?\"\r");
            t.WaitFor("exit=");
        });
        Assert.False(killed, "the session didn't end");
        TextAssert.Has(output, "exit=1");
        TextAssert.Has(output, TswapCli.AttachRuleChecks.ForegroundRefusal);
        TextAssert.Lacks(output, AttachPrompt);
        TextAssert.Lacks(output, AttachPasteOn);
        Assert.Equal("{}", pty.RulesText);
    }

    [LinuxFact]
    public void AttachRule_Foreground_Prompts()
    {
        var pty = new AttachOnPty(_tempDir, _binaryPath, _testKeyHex);
        pty.SetUp();
        var before = pty.HomeFiles();
        var (output, killed) = pty.Run((t, _) =>
        {
            t.WaitFor("$ ");
            t.Type("\"$TSWAP_BIN\" extract rule add attach-setting \"$LOC\"; echo \"e\"\"xit=$?\"\r");
            t.WaitFor(AttachPrompt);
            t.Type(AttachValue + "\r");
            t.WaitFor("exit=");
        });
        Assert.False(killed, "the session didn't end");
        TextAssert.Has(output, "exit=0");
        TextAssert.Has(output, $"Recorded {pty.Location} = {AttachValue}, beside token.");
        using (var doc = JsonDocument.Parse(pty.RulesText))
            Assert.Equal(pty.Location, doc.RootElement.GetProperty("attach_settings")[0].GetProperty("location").GetString());
        var lockPath = TswapCli.CliEnvironment.YubiKeyLockPath(n => n == "HOME" ? pty.Home : null, isPrivileged: false);
        var after = pty.HomeFiles();
        var changed = after.Where(kv => !before.TryGetValue(kv.Key, out var b) || b != kv.Value).Select(kv => kv.Key).ToList();
        Assert.All(changed, p => Assert.True(p == lockPath || lockPath.StartsWith(p + "/", StringComparison.Ordinal),
            "a file under HOME is new or changed: " + Path.GetRelativePath(pty.Home, p)));
        Assert.All(changed, p => Assert.Equal(AttachEuid(), after[p].Uid));
    }

    [LinuxFact]
    public void AttachRule_Signal_PasteOff()
    {
        var pty = new AttachOnPty(_tempDir, _binaryPath, _testKeyHex);
        pty.SetUp();
        var (output, killed) = pty.Run((t, session) =>
        {
            t.WaitFor("$ ");
            t.Type("\"$TSWAP_BIN\" extract rule add attach-setting \"$LOC\"; echo \"e\"\"xit=$?\"\r");
            t.WaitFor(AttachPrompt);
            var tswap = pty.TswapPid(session.Id);
            Assert.True(tswap > 0, "tswap's process wasn't found below the session");
            Assert.Equal(0, AttachKill(tswap, 15)); // SIGTERM
            t.WaitFor("exit=");
        });
        Assert.False(killed, "the session didn't end");
        TextAssert.Has(output, "exit=143");
        var on = output.IndexOf(AttachPasteOn, StringComparison.Ordinal);
        Assert.True(on >= 0 && output.IndexOf(AttachPasteOff, on, StringComparison.Ordinal) > on, "paste off after paste on");
        Assert.Equal("{}", pty.RulesText);
    }

    [LinuxFact]
    public void AttachRule_StopThenCont()
    {
        var pty = new AttachOnPty(_tempDir, _binaryPath, _testKeyHex);
        pty.SetUp();
        var (output, killed) = pty.Run((t, _) =>
        {
            t.WaitFor("$ ");
            t.Type("\"$TSWAP_BIN\" extract rule add attach-setting \"$LOC\"\r");
            t.WaitFor(AttachPrompt);
            t.Type("\x1a"); // Ctrl+Z
            t.WaitFor("Stopped");
            t.Type("fg; echo \"e\"\"xit=$?\"\r");
            t.WaitFor("exit=");
        });
        Assert.False(killed, "the session didn't end");
        TextAssert.Has(output, "exit=1");
        TextAssert.Has(output, TswapCli.Commands.ExtractAttachRule.TakenOverText);
        TextAssert.Lacks(output, "(resumed:");
        var stopped = output.IndexOf("Stopped", StringComparison.Ordinal);
        Assert.True(output.IndexOf(AttachPasteOff, stopped, StringComparison.Ordinal) > stopped, "paste off after the resume");
        Assert.Equal("{}", pty.RulesText);
    }
}
