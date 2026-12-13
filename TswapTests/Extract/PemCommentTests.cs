using System.Text;
using System.Text.Json;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5b (#557, #171), item 8: an own-line YAML comment whose only matches are a PEM private-key header is suspicious
/// only if its block (own-line comments on consecutive lines) holds a body line: 40 or more of <c>[A-Za-z0-9+/=]</c>
/// once the leading <c>#</c>s are removed and the text trimmed. Inline comments, other matches and JSON(C) comments are
/// judged as before. Each body line is built in code from a fixed byte pattern and is checked to be in no output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class PemCommentTests
{
    private const string Header = "-----BEGIN RSA PRIVATE KEY-----";
    private const string Footer = "-----END RSA PRIVATE KEY-----";

    /// <summary>Three 64-character base64 lines of fixture bytes.</summary>
    private static readonly string[] Body = BodyLines();

    private static string[] BodyLines()
    {
        var bytes = new byte[144];
        for (var i = 0; i < bytes.Length; i++)
            bytes[i] = (byte)("B5B-MARK-81-pem"[i % 15] + i * 7 % 13);
        var text = Convert.ToBase64String(bytes);
        return [text[..64], text[64..128], text[128..192]];
    }

    private static readonly string Empty = $"## {Header}\n## ...\n## {Footer}\n";

    private static string WithBody(string indent = "", string trailing = "") =>
        $"{indent}## {Header}\n" + string.Concat(Body.Select(b => $"{indent}## {b}{trailing}\n")) + $"{indent}## {Footer}\n";

    /// <summary>The suspicious comment items of a dry run of <paramref name="text"/> (as <paramref name="name"/>), text and --json.</summary>
    private static List<int> SuspiciousComments(string text, string name = "a.yaml")
    {
        using var f = new ScanFixture();
        File.WriteAllText(Path.Combine(f.Root, name), text, new UTF8Encoding(false));
        var json = f.Run("--dry-run", "--json", name);
        var plain = f.Run("--dry-run", name);
        foreach (var run in new[] { json, plain })
            ExtractVaultTests.NoValue(run, "pem comment", Body);
        return [.. ScanFixture.Items(JsonDocument.Parse(json.Out).RootElement)
            .Where(i => i.GetProperty("action").GetString() == "suspicious" && i.GetProperty("keyPath").GetString() == "(comment)")
            .Select(i => i.GetProperty("line").GetInt32())];
    }

    [Fact]
    public void TheFixtures_AreBodyLines()
    {
        Assert.Equal(3, Body.Length);
        Assert.All(Body, b => Assert.True(b.Length == 64 && b.All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '='), "not a body line"));
    }

    [Fact]
    public void AHeaderWithNoBody_IsNotSuspicious() => Assert.Empty(SuspiciousComments(Empty + "k: v\n"));

    [Fact]
    public void AHeaderWithNoBody_Indented_IsNotSuspicious() =>
        Assert.Empty(SuspiciousComments("x:\n" + string.Concat(Empty.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => "  " + l + "\n")) + "  k: v\n"));

    [Fact]
    public void AHeaderWithNoBody_AfterABom_IsNotSuspicious() => Assert.Empty(SuspiciousComments("\uFEFF" + Empty + "k: v\n"));

    [Fact]
    public void AHeaderWithABody_IsSuspicious() => Assert.Equal([1], SuspiciousComments(WithBody() + "k: v\n"));

    [Fact]
    public void AHeaderWithABody_Indented_IsSuspicious() => Assert.Equal([2], SuspiciousComments("x:\n" + WithBody("  ") + "  k: v\n"));

    [Fact]
    public void ABodyLineWithTrailingSpaces_IsABodyLine() => Assert.Equal([1], SuspiciousComments(WithBody(trailing: "   ") + "k: v\n"));

    [Fact]
    public void AnInlineHeader_IsSuspicious() => Assert.Equal([1], SuspiciousComments($"k: v # {Header}\n"));

    [Fact]
    public void AHeaderWithAListedHost_IsSuspicious() => Assert.Equal([1], SuspiciousComments($"# {Header} https://ntfy.sh/topic\nk: v\n"));

    /// <summary>
    /// GLM final review C1 (orchestrator ruling): no comment is silenced when any V or C trigger-1 match other than the PEM
    /// header fires on it, a match inside the header's own dashes included.
    /// </summary>
    [Theory]
    [InlineData("# -----BEGIN RSA PRIVATE KEY ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ-----\nk: v\n")]
    [InlineData("# -----BEGIN RSA PRIVATE KEY https://ntfy.sh/my-secret-topic -----\nk: v\n")]
    [InlineData("# -----BEGIN RSA PRIVATE KEY password=supersecret -----\nk: v\n")]
    [InlineData("# -----BEGIN RSA PRIVATE KEY eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl-----\nk: v\n")]
    [InlineData("# -----BEGIN RSA PRIVATE KEY----- ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ\nk: v\n")]
    public void AnotherMatch_InOrBesideTheHeader_StaysSuspicious(string yaml) => Assert.Equal([1], SuspiciousComments(yaml));

    [Fact]
    public void AJsoncBlockComment_IsUnchanged() =>
        Assert.Equal([1], SuspiciousComments($"/* {Header}\n{Body[0]}\n{Footer} */\n{{\"k\": \"v\"}}\n", "a.jsonc"));

    [Fact]
    public void ABodyInAnotherBlock_DoesNotCount() =>
        Assert.Empty(SuspiciousComments($"## {Header}\nk: v\n## {Body[0]}\n"));
}
