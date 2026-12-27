using System.Text;
using SecretLocator;
using TswapCli;
using TswapCli.Commands;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3a (#171), Task 3: a <c>k8s-data</c> value's stored value is decided once (D5): its strict base64 decoding when
/// that is text the vault accepts (non-empty, at most 65 536 characters, no U+0000), otherwise the text as written. The
/// stored value is read from the scan's items (<see cref="ExtractCommand.ResultObserverForTests"/>, InternalsVisibleTo).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class K8sDataTests
{
    private const string Decoded = "Move this key to stringData: and write a marker there by hand (key: \"\"  # tswap: NAME); tswap stored the decoded value.";
    private const string AsWritten = "Its stored value is the base64 text, not the secret itself: keep it under data:, and don't fill it into stringData:. Move it out by hand.";
    private const string Sentence = "It is base64 under data: in a Kubernetes Secret.";

    private static string Doc(string data, string? stringData = null) =>
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n" + (stringData is null ? "" : $"stringData:\n{stringData}") + $"data:\n{data}";

    private static string B64(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text));

    /// <summary>One dry run: its output and the scan's items.</summary>
    private static ((int Exit, string Out, string Err) Run, IReadOnlyList<ExtractItem> Items) Scan(ScanFixture f, string yaml)
    {
        f.Write("s.yaml", yaml);
        ExtractScanResult? result = null;
        ExtractCommand.ResultObserverForTests = r => result = r;
        try
        {
            var run = f.Run("--dry-run", "s.yaml");
            Assert.True(result is not null, "the observer saw no scan");
            return (run, result!.Items);
        }
        finally
        {
            ExtractCommand.ResultObserverForTests = null;
        }
    }

    private static ExtractItem Item(IReadOnlyList<ExtractItem> items, string lastKey) =>
        Assert.Single(items, i => i.Path.Segment?.Text == lastKey);

    [Theory]
    [InlineData("Text", "aHVudGVyMg==", "hunter2")]
    [InlineData("CrLfAndTab", null, "a\r\n\tb")]
    public void DecodedRows(string row, string? written, string expected)
    {
        using var f = new ScanFixture();
        var value = written ?? B64(expected);
        var (run, items) = Scan(f, Doc($"  k: {value}\n"));

        var item = Item(items, "k");
        Assert.True(item.Reason == ItemReasons.K8sData, row + ": reason");
        Assert.True(item.StoredValue == expected, row + ": the decoded value is stored");
        Assert.Contains($"plaintext secret would be left in place (would be stored). {Sentence} {Decoded}", run.Out);
        ExtractVaultTests.NoValue(run, row, expected, value);
    }

    [Theory]
    [InlineData("Binary", "/w==")]
    [InlineData("Nul", "YQBi")]
    [InlineData("Unpadded", "aHVudGVyMg")]
    [InlineData("WhiteSpace", "aHVu dGVyMg==")]
    [InlineData("Url", "aHVudGVy_w==")]
    public void AsWrittenRows(string row, string written)
    {
        using var f = new ScanFixture();
        var (run, items) = Scan(f, Doc($"  k: {written}\n"));

        var item = Item(items, "k");
        Assert.True(item.Reason == ItemReasons.K8sData, row + ": reason");
        Assert.True(item.StoredValue == written, row + ": the text as written is stored");
        Assert.Contains($"plaintext secret would be left in place (would be stored). {Sentence} {AsWritten}", run.Out);
        ExtractVaultTests.NoValue(run, row, written);
    }

    [Fact]
    public void Nul_DecodesToAValueWithNul()
    {
        // The Nul row's input really is base64 of a, U+0000, b (so the row tests the NUL rule, not the decoding).
        Assert.Equal("a\0b", Encoding.UTF8.GetString(Convert.FromBase64String("YQBi")));
    }

    [Fact]
    public void OverCap()
    {
        using var f = new ScanFixture();
        var written = B64(new string('a', 50_000));
        Assert.True(written.Length > 65_536, "the row's input is over the cap");
        var (run, items) = Scan(f, Doc($"  k: {written}\n"));

        var item = Item(items, "k");
        Assert.Equal(ItemReasons.NotStorable, item.Reason);
        Assert.False(item.Stored);
        Assert.Contains("plaintext secret would be left in place, not stored: tswap can't store this value exactly. Move it out by hand", run.Out);
    }

    [Fact]
    public void DecodedAlreadyInVault()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("hunter2", "ingest", "db-pass");
        var (run, items) = Scan(f, Doc("  k: aHVudGVyMg==\n"));

        var item = Item(items, "k");
        Assert.Equal(("vault", "db-pass"), (item.Reused, item.SecretName));
        Assert.Contains($" -> db-pass: plaintext secret would be left in place (would be stored). {Sentence} {Decoded}", run.Out);
        ExtractVaultTests.NoValue(run, "decoded in vault", "hunter2");
    }

    [Fact]
    public void StringDataEqualsDecoded()
    {
        using var f = new ScanFixture();
        var (run, items) = Scan(f, Doc("  k: aHVudGVyMg==\n", "  x: hunter2\n"));

        var x = Item(items, "x");
        var k = Item(items, "k");
        Assert.Equal(x.SecretName, k.SecretName);
        Assert.Equal(("new", "run"), (x.Reused, k.Reused));
        ExtractVaultTests.NoValue(run, "stringData", "hunter2");
    }

    [Fact]
    public void UnderExcludedKey()
    {
        using var f = new ScanFixture();
        var (run, items) = Scan(f, Doc("  existing_k: aHVudGVyMg==\n"));

        var item = Item(items, "existing_k");
        Assert.Equal(ItemReasons.ExcludedShape, item.Reason);
        Assert.Equal("hunter2", item.StoredValue);
        ExtractVaultTests.NoValue(run, "excluded", "hunter2");
    }
}
