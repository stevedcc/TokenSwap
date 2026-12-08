using System.Text;
using TswapCli.Commands;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3b (#171), Task 3: fill-time attach through <c>extract</c>, entries planted in the rules file over
/// <see cref="FakeRulesFileSystem"/> with a real MAC under the test vault's key. Every row with an applied entry is
/// [UnixFact]: an entry names a POSIX real path.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class AttachRunTests : IDisposable
{
    public void Dispose()
    {
        ExtractScan.VaultForTests = null;
        ExtractCommand.FileFactsForTests = null;
    }

    private const string Unix = "the operator rules file is POSIX (D9): there is none on Windows";
    internal const string Id = "0123456789abcdef";
    internal const string Url = "https://auth.example.com/oauth/token";

    internal static string Mac(ScanFixture f, string value)
    {
        using var key = AttachMacKey.Derive(f.VaultKey);
        return AttachMac.Compute(key, Id, value);
    }

    /// <summary>Plants one entry at <c>&lt;root&gt;/&lt;file&gt;#&lt;keyPart&gt;</c> whose MAC is <paramref name="value"/>'s.</summary>
    internal static void Plant(ScanFixture f, string value, string keyPart = "token_url@1", string file = "a.yaml") =>
        f.Rules.WithFile($"{{\"attach_settings\": [{{\"id\": \"{Id}\", \"location\": \"{f.Root}/{file}#{keyPart}\", " +
            $"\"value_mac\": \"{Mac(f, value)}\"}}]}}");

    private static int WouldAttachLines(string stdout) =>
        stdout.Split('\n').Count(l => l.StartsWith("      would attach (if the value is the one typed at rule add) to ", StringComparison.Ordinal));

    private const string NoTarget = "  \u00b7 line 2  token_url: the attach rule for this location does nothing (no secret sits beside it)\n";

    private static string MarkerFile => "token: \"\"  # tswap: s1\ntoken_url: " + Url + "\n";

    private static void NoValue((int Exit, string Out, string Err) run, string row, params string[] values) =>
        ExtractVaultTests.NoValue(run, row, [Url, .. values]);

    // ---------------------------------------------------------------- marker targets (D2)

    [UnixFact(Unix)]
    public void MarkerTarget_Live()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("s1-value-Zq9", "ingest", "s1");
        Plant(f, Url);
        f.Write("a.yaml", MarkerFile);

        var dry = f.Run("--dry-run", "a.yaml");

        Assert.Contains("      would attach (if the value is the one typed at rule add) to s1 as field token_url\n", dry.Out);
        Assert.Equal(1, WouldAttachLines(dry.Out));
        NoValue(dry, "marker live", "s1-value-Zq9");
    }

    [UnixFact(Unix)]
    public void MarkerTarget_Deleted()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("s1-value-Zq9", "ingest", "s1");
        f.Machine.Ok("", "delete", "s1");
        Plant(f, Url);
        f.Write("a.yaml", MarkerFile);

        var dry = f.Run("--dry-run", "a.yaml");

        Assert.Equal(0, WouldAttachLines(dry.Out));
        Assert.Contains(NoTarget, dry.Out);
        NoValue(dry, "marker deleted", "s1-value-Zq9");
    }

    [UnixFact(Unix)]
    public void MarkerTarget_Absent()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        f.Write("a.yaml", MarkerFile);

        var dry = f.Run("--dry-run", "a.yaml");

        Assert.Equal(0, WouldAttachLines(dry.Out));
        Assert.Contains(NoTarget, dry.Out);
        // Suggestions keep Targets (D2): the absent marker still makes token_url a suggestion with its rule line.
        Assert.Contains($"    sudo tswap extract rule add attach-setting '{f.Root}/a.yaml#token_url@1'\n", dry.Out);
        NoValue(dry, "marker absent");
    }

    [UnixFact(Unix)]
    public void MarkerTarget_Burned()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("s1-value-Zq9", "ingest", "s1");
        f.Machine.Ok("", "burn", "s1", "test");
        Plant(f, Url);
        f.Write("a.yaml", MarkerFile);

        var dry = f.Run("--dry-run", "a.yaml");

        Assert.Contains("      would attach (if the value is the one typed at rule add) to s1 as field token_url\n", dry.Out);
        NoValue(dry, "marker burned", "s1-value-Zq9");
    }

    [UnixFact(Unix)]
    public void MarkerTarget_Previous()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("s1-value-Zq9", "ingest", "s1");
        Plant(f, Url);
        f.Write("a.yaml", "token: \"\"  # tswap: s1:previous\ntoken_url: " + Url + "\n");

        var dry = f.Run("--dry-run", "a.yaml");

        Assert.Equal(0, WouldAttachLines(dry.Out));
        Assert.Contains(NoTarget, dry.Out);
        NoValue(dry, "marker previous", "s1-value-Zq9");
    }

    // ---------------------------------------------------------------- one target per secret (D2)

    [UnixFact(Unix)]
    public void TwoSiblingsOneSecret()
    {
        using var f = new ScanFixture();
        Plant(f, "https://auth.example.com/t", "token_url@1");
        f.Write("a.yaml", "a_token: Zq9-same\nb_token: Zq9-same\ntoken_url: https://auth.example.com/t\n");

        var dry = f.Run("--dry-run", "a.yaml");

        Assert.Equal(1, WouldAttachLines(dry.Out));
        Assert.Contains("      would attach (if the value is the one typed at rule add) to a-a_token as field token_url\n", dry.Out);
        NoValue(dry, "two siblings", "Zq9-same", "https://auth.example.com/t");
    }

    // ---------------------------------------------------------------- never-suggest (D2)

    [UnixFact(Unix)]
    public void EncodedSecret_NeverSuggest()
    {
        foreach (var (row, value) in new[]
                 {
                     ("percent-encoded", "https://auth.example.com/deep%2Dhidden%2Dtoken%2D77"),
                     ("format-split", "https://auth.example.com/deep\u200b-hidden-token-77"),
                 })
        {
            using var f = new ScanFixture();
            f.Machine.Ok("deep-hidden-token-77", "ingest", "held");
            Plant(f, value);
            f.Write("a.yaml", "token: q9z-secret-1\ntoken_url: " + value + "\n");

            var dry = f.Run("--dry-run", "a.yaml");

            Assert.True(WouldAttachLines(dry.Out) == 0, row + ": would attach");
            Assert.True(dry.Out.Contains("  \u00b7 line 2  token_url: the attach rule for this location does nothing (the value there may be a secret;",
                StringComparison.Ordinal), row + ": no never-suggest note");
            NoValue(dry, row, "deep-hidden-token-77", value, "q9z-secret-1");
        }
    }

    /// <summary>
    /// Row (a), adapted (named in the commit): a setting inside a Kubernetes Secret is never-suggest by its Kubernetes hit
    /// alone, so the setting sits in a second document of the file, beside its own token, while the first document's
    /// <c>data:</c> value decodes to text the setting holds.
    /// </summary>
    [UnixFact(Unix)]
    public void PlannedKeyText_NeverSuggest()
    {
        using var f = new ScanFixture();
        var data = Convert.ToBase64String(Encoding.UTF8.GetBytes("auth.example.com"));
        Plant(f, Url, "token_url@2");
        f.Write("a.yaml", "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\ndata:\n  other: " + data + "\n---\n" +
            "token: q9z-secret-2\ntoken_url: " + Url + "\n");

        var dry = f.Run("--dry-run", "a.yaml");

        Assert.Equal(0, WouldAttachLines(dry.Out));
        Assert.Contains("token_url: the attach rule for this location does nothing (the value there may be a secret;", dry.Out);
        Assert.DoesNotContain("sudo tswap extract rule add attach-setting", dry.Out);
        NoValue(dry, "planned k8s-data text", "q9z-secret-2", data, "auth.example.com");
    }

    // ---------------------------------------------------------------- the MAC (D1, D2)

    [UnixFact(Unix)]
    public void DryRun_NeverChecksMac()
    {
        using var f = new ScanFixture();
        Plant(f, "https://other.example.com/x");
        f.Write("a.yaml", "token: q9z-secret-1\ntoken_url: " + Url + "\n");

        var dry = f.Run("--dry-run", "a.yaml");

        Assert.Contains("      would attach (if the value is the one typed at rule add) to a-token as field token_url\n", dry.Out);
        Assert.DoesNotContain("value-changed", dry.Out);
        Assert.DoesNotContain("differs from the one typed at rule add", dry.Out);
        NoValue(dry, "dry run mac", "q9z-secret-1", "https://other.example.com/x");
    }
}
