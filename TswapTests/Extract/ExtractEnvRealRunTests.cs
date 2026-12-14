using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using TswapCli;
using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5c Task 4 (#557 finding 3), D4: the real run over Compose list entries: the rewrite in the D1 forms, the fill
/// back to the original bytes, the rerun, and the failed writes. Every value is a marker; no output, file text or value is
/// ever compared with Assert.Equal (SHA-256 only).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExtractEnvRealRunTests : IDisposable
{
    public void Dispose()
    {
        ExtractWrite.BeforeRereadForTests = null;
        DirectoryOwnerMatcher.ReplaceCallsForTests = null;
    }

    internal static readonly string[] Values =
        ["B5C-VAL-a1b2c3d4", "B5C-VAL-e5f6a7b8", "B5C-VAL-c9d0e1f2", "B5C-VAL-13243546", "B5C-VAL-5768798a"];

    internal static readonly string Compose =
        "services:\n  app:\n    environment:\n" +
        $"      - DB_PASSWORD={Values[0]}\n" +
        $"      - \"API_TOKEN={Values[1]}\"\n" +
        $"      - 'SMTP_PASS={Values[2]}'\n" +
        "      - MODE=batch\n" +
        "  worker:\n" +
        $"    environment: [MODE=batch, \"REDIS_PASSWORD={Values[3]}\"]\n" +
        "  db:\n    environment:\n" +
        $"      POSTGRES_PASSWORD: {Values[4]}\n";

    private const string File1 = "docker-compose.yml";

    private static void NoValue((int Exit, string Out, string Err) run, string row) => ExtractVaultTests.NoValue(run, row, Values);

    internal static string Sha(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    private static string Sha(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));

    internal static readonly Regex InsertedMarker = new(@"  # tswap: [A-Za-z0-9_:-]+", RegexOptions.CultureInvariant);

    private static List<(string Action, string? Reason)> Items(string json) =>
        [.. ScanFixture.Items(JsonDocument.Parse(json).RootElement)
            .Select(i => (i.GetProperty("action").GetString()!, i.TryGetProperty("reason", out var r) ? r.GetString() : null))];

    private static string[] Temporaries(ScanFixture f) => Directory.GetFiles(f.Root, "*.tmp");

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RealRun_RoundTrip(bool json)
    {
        using var f = new ScanFixture();
        var path = f.Write(File1, Compose);
        var dry = f.Run(json ? ["--dry-run", "--json", File1] : ["--dry-run", File1]);
        NoValue(dry, "dry run");
        Assert.True(dry.Exit == 0, "the dry run exits 0");

        var run = f.Run(json ? ["--json", File1] : [File1]);
        NoValue(run, "real run");
        Assert.True(run.Exit == 0, "exit 0");

        var written = File.ReadAllText(path).Split('\n');
        Assert.True(Regex.IsMatch(written[3], @"\A      - DB_PASSWORD=  # tswap: [a-z0-9_-]+:env\z"), "the D1 form of written[3]");
        Assert.True(Regex.IsMatch(written[4], "\\A      - \"API_TOKEN=\"  # tswap: [a-z0-9_-]+:env\\z"), "the D1 form of written[4]");
        Assert.True(Regex.IsMatch(written[5], @"\A      - 'SMTP_PASS='  # tswap: [a-z0-9_-]+:env\z"), "the D1 form of written[5]");
        Assert.True(written[6] == "      - MODE=batch", "the non-secret entry is kept");
        Assert.True(Regex.IsMatch(written[8], "\\A    environment: \\[MODE=batch, \"REDIS_PASSWORD=\"\\]  # tswap: [a-z0-9_-]+:env\\z"), "the D1 form of written[8]");
        Assert.True(Regex.IsMatch(written[11], "\\A      POSTGRES_PASSWORD: \"\"  # tswap: [a-z0-9_-]+(:plain)?\\z"), "the D1 form of written[11]");

        // The fill (apply, the engine run's {{@file}} uses) gives the original bytes once the inserted markers are cut out.
        var filled = f.Machine.Run("", "apply", path);
        Assert.True(filled.Exit == 0, "the fill");
        Assert.True(Sha(InsertedMarker.Replace(filled.Out.ReplaceLineEndings("\n"), "")) == Sha(Compose), "the filled copy, markers cut out, is the original");

        // A rerun converts nothing.
        var again = f.Run("--json", File1);
        NoValue(again, "rerun");
        Assert.True(again.Exit == 0, "the rerun exits 0");
        Assert.True(Items(again.Out).All(i => i.Action != "converted"), "the rerun converts nothing");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ChangedDuringRun_KeepsTheEdit(bool json)
    {
        using var f = new ScanFixture();
        var path = f.Write(File1, Compose);
        ExtractWrite.BeforeRereadForTests = _ => File.AppendAllText(path, "other: 1\n");

        var run = f.Run(json ? ["--json", File1] : [File1]);

        NoValue(run, "changed");
        Assert.True(run.Exit == 3, "exit 3");
        Assert.True(Sha(File.ReadAllBytes(path)) == Sha(Compose + "other: 1\n"), "the seam's edit stands, nothing of the plan written");
        Assert.True(Temporaries(f).Length == 0, "no temporary file");
        if (json)
            Assert.True(Items(run.Out).Where(i => i.Action == "left-in-place").All(i => i.Reason == "changed")
                && Items(run.Out).Count(i => i.Reason == "changed") == 5, "the items say changed");
        else
            Assert.True(run.Out.Contains("not rewritten (it changed while extract ran)", StringComparison.Ordinal), "the file says changed");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WriteFailed_LeavesTheFileIntact(bool json)
    {
        using var f = new ScanFixture();
        var path = f.Write(File1, Compose);
        DirectoryOwnerMatcher.ReplaceCallsForTests = new FailingReplace();

        var run = f.Run(json ? ["--json", File1] : [File1]);

        NoValue(run, "write-failed");
        Assert.True(run.Exit == 3, "exit 3");
        Assert.True(Sha(File.ReadAllBytes(path)) == Sha(Compose), "the original, byte for byte");
        Assert.True(Temporaries(f).Length == 0, "no temporary file");
        if (json)
            Assert.True(Items(run.Out).Count(i => i.Reason == "write-failed") == 5, "the items say write-failed");
        else
            Assert.True(run.Out.Contains("not rewritten (the write failed)", StringComparison.Ordinal), "the file says write-failed");
    }

    /// <summary>Every rename and replace fails (both platforms' paths), so the write fails with the target untouched.</summary>
    private sealed class FailingReplace : ReplaceCalls
    {
        public override int Rename(string source, string target) => 13;

        public override void Replace(string source, string target, string backup) => throw new IOException("b5c");
    }
}
