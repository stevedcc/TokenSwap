using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// Brief T75 (#496), Task 2: <c>tocomment</c> takes exactly one file and <c>--dry-run</c> once or more, before or after
/// it. The refused shapes are rows of <see cref="CommandArgumentErrorTests"/>; these are the accepted ones.
/// </summary>
public sealed class ToCommentArgumentTests : IDisposable
{
    private const string A = "Aaaaaaaaaaaaaaaaaaaa1";
    private const string Content = $"pw: {A}\n";

    private readonly FleetMachine _m;

    public ToCommentArgumentTests()
    {
        _m = new FleetMachine("tocomment-args", SimulatedYubiKeyService.WithKeys(SerialA));
        InitRecordVault(_m);
        _m.Ok(A, "ingest", "pw");
    }

    public void Dispose() => _m.Dispose();

    // WriteLine ends a line with Environment.NewLine ("\r\n" on Windows); the expected texts below use "\n".
    private static (int Exit, string Out, string Err) Lf((int Exit, string Out, string Err) result) =>
        (result.Exit, result.Out.ReplaceLineEndings("\n"), result.Err.ReplaceLineEndings("\n"));

    private (int Exit, string Out, string Err) DryRun(params string[] args)
    {
        var path = _m.PathOf("values.yaml");
        File.WriteAllText(path, Content);
        var result = Lf(_m.Run("", ["tocomment", .. args.Select(a => a == "FILE" ? path : a)]));
        Assert.Equal(Content, File.ReadAllText(path));
        Assert.DoesNotContain(A, result.Out);
        Assert.DoesNotContain(A, result.Err);
        return result;
    }

    [Theory]
    [InlineData("--dry-run", "FILE")]
    [InlineData("FILE", "--dry-run", "--dry-run")]
    [InlineData("--dry-run", "--dry-run", "FILE")]
    public void DryRun_BeforeTheFileOrRepeated_RunsAsTodaysForm(params string[] args)
    {
        var reference = DryRun("FILE", "--dry-run");
        Assert.Equal(0, reference.Exit);
        Assert.Contains("(dry run) 1 line(s) would be modified.", reference.Err);

        var (exit, stdout, stderr) = DryRun(args);

        Assert.Equal(0, exit);
        Assert.Equal(reference.Out, stdout);
        Assert.Equal(reference.Err, stderr);
    }

    [Fact]
    public void ASingleDashArgument_IsAFileName()
    {
        var (exit, stdout, stderr) = Lf(_m.Run("", ["tocomment", "-x"]));

        Assert.Equal(1, exit);
        Assert.Contains("File not found: -x", stderr);
        Assert.DoesNotContain("Usage:", stderr);
        Assert.DoesNotContain(A, stdout);
        Assert.DoesNotContain(A, stderr);
    }

    [Fact]
    public void AFileNamedWithTwoDashes_IsConverted_ByAPathThatDoesNotStartWithThem()
    {
        var path = _m.PathOf("--x.yaml");
        File.WriteAllText(path, Content);

        var (exit, stdout, stderr) = Lf(_m.Run("", ["tocomment", path]));

        Assert.Equal(0, exit);
        Assert.Equal("pw: \"\"  # tswap: pw\n", File.ReadAllText(path));
        Assert.DoesNotContain(A, stdout);
        Assert.DoesNotContain(A, stderr);
    }
}
