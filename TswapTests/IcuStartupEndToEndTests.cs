using System.Diagnostics;
using TswapCli;
using TswapCore.Broker;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests;

/// <summary>
/// Brief T71 (#463), end to end through the built binary: with ICU hidden by bubblewrap (<c>/dev/null</c> bound over every
/// real <c>libicuuc</c> and <c>libicui18n</c> file <c>ldconfig -p</c> lists, so <c>dlopen</c> fails), tswap says which
/// package to install instead of the .NET runtime's abort. Gated by <see cref="SandboxBed.CanRun"/>: under
/// <c>CI_REQUIRE_BWRAP=1</c> it fails instead of skipping.
/// </summary>
[Trait("Category", "E2E")]
public class IcuStartupEndToEndTests(TswapBinaryFixture binary, ITestOutputHelper output) : IClassFixture<TswapBinaryFixture>
{
    [LinuxFact("ICU is a library tswap loads on Linux only")]
    public void WithoutIcu_TswapSaysInstallLibicu()
    {
        if (!SandboxBed.CanRun(output))
            return;
        var files = IcuFiles();
        string[] hide = [.. files.SelectMany(f => new[] { "--ro-bind", "/dev/null", f })];

        // The hide itself first, in the same sandbox, as contrib/packaging/package.sh does: so "ICU still visible" can't
        // pass for "tswap didn't refuse".
        var check = Bwrap([.. hide, "sh", "-c", "for f; do [ ! -s \"$f\" ] || exit 1; done", "sh", .. files]);
        Assert.True(check.Exit == 0, $"bwrap did not hide {string.Join(' ', files)}: {check.Error}");

        var run = Bwrap([.. hide, binary.BinaryPath, "--version"]);

        Assert.True(run.Exit == 1, $"exit {run.Exit}\nstdout: {run.Out}\nstderr: {run.Error}");
        Assert.Equal(IcuStartupCheck.MissingText + "\n", run.Error);
        Assert.Equal("", run.Out);
        Assert.DoesNotContain("Process terminated", run.Error);
    }

    [LinuxFact("ICU is a library tswap loads on Linux only")]
    public void WithIcu_TswapStartsAsBefore()
    {
        if (!SandboxBed.CanRun(output))
            return;

        var run = Bwrap([binary.BinaryPath, "--version"]);

        Assert.True(run.Exit == 0, $"exit {run.Exit}\nstdout: {run.Out}\nstderr: {run.Error}");
    }

    /// <summary>
    /// Every real file (symlinks resolved, duplicates dropped) that <c>ldconfig -p</c> lists for <c>libicuuc.so.*</c> and
    /// <c>libicui18n.so.*</c>. Fails (never skips) when there is no <c>ldconfig</c> or no such file: the test host itself
    /// loads ICU, so either means this probe is broken.
    /// </summary>
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static string[] IcuFiles()
    {
        var ldconfig = new[] { "/sbin/ldconfig", "/usr/sbin/ldconfig" }.FirstOrDefault(File.Exists)
                       ?? (Environment.GetEnvironmentVariable("PATH") ?? "").Split(':', StringSplitOptions.RemoveEmptyEntries)
                           .Select(dir => Path.Combine(dir, "ldconfig")).FirstOrDefault(File.Exists);
        Assert.True(ldconfig is not null, "no ldconfig at /sbin, /usr/sbin or on PATH");

        var listing = Run(ldconfig!, ["-p"]);
        Assert.True(listing.Exit == 0, $"ldconfig -p failed: {listing.Error}");
        var files = listing.Out.Split('\n')
            .Select(line => line.Trim())
            .Where(line => line.StartsWith("libicuuc.so.", StringComparison.Ordinal) || line.StartsWith("libicui18n.so.", StringComparison.Ordinal))
            .Select(line => line[(line.IndexOf("=> ", StringComparison.Ordinal) + 3)..].Trim())
            .Select(path => BrokerNative.RealPath(path))
            .OfType<string>()
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToArray();
        Assert.True(files.Length > 0, "ldconfig -p lists no libicuuc or libicui18n file, but the test host loads ICU");
        return files;
    }

    private static (int Exit, string Out, string Error) Bwrap(string[] args) =>
        Run(SandboxBed.BwrapPath, ["--dev-bind", "/", "/", .. args]);

    private static (int Exit, string Out, string Error) Run(string program, string[] args)
    {
        var psi = new ProcessStartInfo(program)
        {
            UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (var a in args)
            psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        p.StandardInput.Close();
        var error = p.StandardError.ReadToEndAsync();
        var stdout = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, stdout, error.Result);
    }
}
