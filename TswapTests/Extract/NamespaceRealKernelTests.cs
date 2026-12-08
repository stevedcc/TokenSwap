using System.Security.Cryptography;
using System.Diagnostics;
using System.Text.Json;
using TswapCli.Commands;
using TswapCore.Agent;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Runs only with <c>TSWAP_TEST_NAMESPACE_PROOF=1</c>, which also turns every skip into a failure.</summary>
public sealed class NamespaceProofFactAttribute : FactAttribute
{
    public const string Variable = "TSWAP_TEST_NAMESPACE_PROOF";

    public static bool On => Environment.GetEnvironmentVariable(Variable) == "1";

    public NamespaceProofFactAttribute()
    {
        if (!On)
            Skip = $"opt-in: set {Variable}=1 on a Linux 6.17+ host outside any sandbox (the release gate, AGENTS.md)";
    }
}

/// <summary>
/// Brief T72b (#171), Task 9: the real kernel. The probe must prove the host's own namespaces, and every adversarial
/// namespace a non-root user can make must leave the operator rules unverified without touching <c>/etc/tswap</c>.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class NamespaceRealKernelTests(TswapBinaryFixture binary) : IClassFixture<TswapBinaryFixture>
{
    private static void Required(bool condition, string what) => Assert.True(condition, $"{NamespaceProofFactAttribute.Variable}=1: {what}");

    [NamespaceProofFact]
    public void RealProbe_ProvesTheHost()
    {
        Required(OperatingSystem.IsLinux(), "the real-kernel tests run on Linux only");
        var proof = NamespaceProbe.Probe(new RealNamespaceCalls());
        Assert.True(proof.Proved, $"the real probe didn't prove the host: {proof.Reason}");

        using var f = new ScanFixture { Calls = new RealNamespaceCalls() };
        f.Rules.WithFile("{\"value_prefixes\": [\"acme_\"]}");
        f.Write("a.yaml", "note: acme_abcdefghij\n");
        var report = f.Json("a.yaml");
        Assert.Equal("applied", report.GetProperty("operatorRules").GetString());
        Assert.Single(report.GetProperty("items").EnumerateArray());
    }

    private static string? Which(string tool) =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(':').Select(d => Path.Combine(d, tool)).FirstOrDefault(File.Exists);

    /// <summary>Runs a shell line (the binary as <c>$TSWAP</c>, a clean YAML file as <c>$FILE</c>), under strace when it is installed.</summary>
    private (int Exit, JsonElement? Report, string Err, string Trace) Adversarial(string line)
    {
        var dir = Directory.CreateTempSubdirectory("tswap-r5-");
        try
        {
            var file = Path.Combine(dir.FullName, "a.yaml");
            File.WriteAllText(file, "password: q9z\n");
            // Brief B3a (setup only, controller 2026-12-07): a dry run opens the vault, so each row gets a throwaway vault in
            // test mode (the simulated TPM), never the real config folder.
            var config = Path.Combine(dir.FullName, "config");
            var testKey = Environment.GetEnvironmentVariable("TSWAP_TEST_KEY") is { Length: > 0 } k ? k : Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            var init = new ProcessStartInfo(binary.BinaryPath) { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = dir.FullName };
            foreach (var a in new[] { "init", "--tpm", "--no-password", "--no-recovery" })
                init.ArgumentList.Add(a);
            init.Environment["TSWAP_TEST_KEY"] = testKey;
            init.Environment["TSWAP_CONFIG_DIR"] = config;
            using (var i = Process.Start(init)!)
            {
                var initOut = i.StandardOutput.ReadToEnd() + i.StandardError.ReadToEnd();
                i.WaitForExit();
                Required(i.ExitCode == 0, "the throwaway vault's init must succeed: " + initOut);
            }
            var trace = Path.Combine(dir.FullName, "trace");
            var strace = Which("strace");
            Required(strace is not null, "strace must be installed");
            var psi = new ProcessStartInfo(strace!) { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = dir.FullName };
            foreach (var a in new[] { "-f", "-e", "trace=%file,openat2,name_to_handle_at", "-o", trace, "sh", "-c", line })
                psi.ArgumentList.Add(a);
            psi.Environment["TSWAP"] = binary.BinaryPath;
            psi.Environment["FILE"] = file;
            psi.Environment["TSWAP_TEST_KEY"] = testKey;
            psi.Environment["TSWAP_CONFIG_DIR"] = config;
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEnd();
            var stderr = p.StandardError.ReadToEnd();
            p.WaitForExit();
            JsonElement? report = stdout.TrimStart().StartsWith('{') ? JsonDocument.Parse(stdout).RootElement.Clone() : null;
            return (p.ExitCode, report, stderr, File.Exists(trace) ? File.ReadAllText(trace) : "");
        }
        finally
        {
            dir.Delete(true);
        }
    }

    private void Unverified(string line, string reason)
    {
        Required(OperatingSystem.IsLinux(), "the real-kernel tests run on Linux only");
        var (exit, report, err, trace) = Adversarial(line);
        Assert.True(report is not null, $"no report: exit {exit}: {err}");
        Assert.Equal("unverified", report.Value.GetProperty("operatorRules").GetString());
        Assert.Equal(reason, report.Value.GetProperty("operatorRulesReason").GetString());
        Assert.True(exit >= 2, $"exit {exit}");
        Assert.DoesNotContain("/etc/tswap", trace);
    }

    private const string Run = "exec \"$TSWAP\" extract --dry-run --json \"$FILE\"";

    [NamespaceProofFact]
    public void UnshareUser_NoMap() => Unverified($"exec unshare --user sh -c '{Run}'", NamespaceProbe.UserReason);

    [NamespaceProofFact]
    public void FakeUidMap_OnATmpfsProc() => Unverified(
        "exec unshare --user --map-current-user --mount --keep-caps sh -c 'mount -t tmpfs none /proc && mkdir -p /proc/self && " +
        $"printf \"0 0 4294967295\\n\" > /proc/self/uid_map && {Run}'", NamespaceProbe.UserReason);

    [NamespaceProofFact]
    public void FakeUidMap_BindMountedOverItsOwnEntry() => Unverified(
        "printf \"0 0 4294967295\\n\" > map && exec unshare --user --map-current-user --mount --keep-caps sh -c " +
        $"'mount --bind map /proc/self/uid_map && {Run}'", NamespaceProbe.UserReason);

    [NamespaceProofFact]
    public void ANestedNamespace_AtTheUsersUid() => Unverified(
        $"exec unshare --user --map-root-user --mount sh -c 'exec unshare --user --map-user={Environment.GetEnvironmentVariable("UID") ?? "1000"} " +
        $"--map-group={Environment.GetEnvironmentVariable("GID") ?? "1000"} sh -c \"{Run.Replace("\"", "\\\"")}\"'", NamespaceProbe.UserReason);

    [NamespaceProofFact]
    public void TheHostsUserNamespace_BoundOverTheChilds()
    {
        // Probe first: a bind of /proc/<pid>/ns/user over /proc/self/ns/user. The kernel refuses binds onto /proc's
        // namespace links; if it does, the row is dropped (Task 9, case 5) and this fact says so.
        var (exit, _, err, _) = Adversarial(
            $"exec unshare --user --map-current-user --mount sh -c 'mount --bind /proc/{Environment.ProcessId}/ns/user /proc/self/ns/user && {Run}'");
        if (exit != 0 && err.Contains("mount", StringComparison.Ordinal))
            return; // the kernel refused the bind: dropped, reported in the commit message
        Unverified($"exec unshare --user --map-current-user --mount sh -c 'mount --bind /proc/{Environment.ProcessId}/ns/user /proc/self/ns/user && {Run}'",
            NamespaceProbe.UserReason);
    }
}
