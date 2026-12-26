using System.Text.Json;
using SecretLocator;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3a (#171), Task 6: <c>elsewhere</c> (D8): a stored or planned value inside a comment, a key or a larger value,
/// found through B6's <c>SecretMatcher.Matches</c> over the raw text, every decoded scalar and comment, their decoded
/// copies and white-space-stripped folded values; one item per span, left in place, naming the secret. Every row asserts
/// that no output holds a value (I4).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ElsewhereTests
{
    private const string Long = "hunter2-long";

    /// <summary>
    /// Brief B5f (#557), item A: only a secret-like value's repeats are listed, so these rows store their value in the vault
    /// first, under the name the run would give it (the vault's value is secret-like; the rows still see the scan itself).
    /// </summary>
    private static void Stored(ScanFixture f, string value, string name) => f.Machine.Ok(value, "ingest", name);

    private sealed record Row(int Line, string KeyPath, string Action, string? Reason, string? Name);

    private static (List<Row> Items, (int Exit, string Out, string Err) Run) Scan(ScanFixture f, string text, params string[] values)
    {
        f.Write("a.yaml", text);
        var run = f.Run("--dry-run", "a.yaml");
        var (_, json, _) = f.Run("--dry-run", "--json", "a.yaml");
        ExtractVaultTests.NoValue((run.Exit, run.Out + json, run.Err), "elsewhere", values);
        var items = ScanFixture.Items(JsonDocument.Parse(json).RootElement)
            .Select(i => new Row(i.GetProperty("line").GetInt32(), i.GetProperty("keyPath").GetString()!, i.GetProperty("action").GetString()!,
                i.TryGetProperty("reason", out var r) ? r.GetString() : null, i.TryGetProperty("name", out var n) ? n.GetString() : null))
            .ToList();
        return (items, run);
    }

    private static Row Elsewhere(int line, string keyPath, string name) => new(line, keyPath, "left-in-place", ItemReasons.Elsewhere, name);

    /// <summary>The converted item of line 1 (<c>password</c>, or the key given).</summary>
    private static Row Converted(string key = "password") => new(1, key, "converted", null, "a-" + key);

    [Fact]
    public void InComment()
    {
        using var f = new ScanFixture();
        Stored(f, Long, "a-password");
        var (items, run) = Scan(f, $"password: {Long}\n# was {Long}\n", Long);
        Assert.Equal([Converted(), Elsewhere(2, "(comment)", "a-password")], items);
        Assert.Contains("  ⚠ a-password: repeated 1 time elsewhere (line 2): plaintext secret would be left in place (would be stored). It is a stored value " +
            "inside a comment, a key or a larger value, which a marker can't name, or a short or all-digit value equal to one stored elsewhere, " +
            "which tswap doesn't convert on that alone: check whether it is the secret. Move it out by hand, before anything else reads this file.", run.Out);
    }

    [Fact]
    public void InLargerValue()
    {
        using var f = new ScanFixture();
        Stored(f, Long, "a-password");
        var (items, _) = Scan(f, $"password: {Long}\ncmd: \"login {Long} now\"\n", Long);
        Assert.Equal([Converted(), Elsewhere(2, "cmd", "a-password")], items);
    }

    [Fact]
    public void InKey()
    {
        using var f = new ScanFixture();
        Stored(f, Long, "a-password");
        var (items, _) = Scan(f, $"password: {Long}\n{Long}-x: 1\n", Long);
        Assert.Equal([Converted(), Elsewhere(2, "[key]", "a-password")], items);
    }

    [Fact]
    public void EscapedSpelling()
    {
        // Only the decoded scalar holds the value (the file holds -); a whole-value equal would be rule F's.
        using var f = new ScanFixture();
        Stored(f, Long, "a-password");
        var (items, _) = Scan(f, $"password: {Long}\nnote: \"see hunter2\\u002Dlong\"\n", Long);
        Assert.Equal([Converted(), Elsewhere(2, "note", "a-password")], items);
    }

    [Fact]
    public void SingleQuoteDoubled()
    {
        using var f = new ScanFixture();
        Stored(f, "it's-a-secret!", "a-password");
        var (items, _) = Scan(f, "password: \"it's-a-secret!\"\nnote: 'say it''s-a-secret!'\n", "it's-a-secret!");
        Assert.Equal([Converted(), Elsewhere(2, "note", "a-password")], items);
    }

    [Fact]
    public void VaultValue()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-storedvalue", "ingest", "stored");
        var (items, _) = Scan(f, "replicas: 3\n# Zq9-storedvalue\n", "Zq9-storedvalue");
        Assert.Equal([Elsewhere(2, "(comment)", "stored")], items);
    }

    [Fact]
    public void Short_WholeTokenOnly()
    {
        using var f = new ScanFixture();
        Stored(f, "1234", "a-pin");
        var (items, _) = Scan(f, "pin: 1234\nport: 81234\n# 1234\n");
        Assert.Equal([Converted("pin"), Elsewhere(3, "(comment)", "a-pin")], items);
    }

    [Fact]
    public void BeatsSuspicious()
    {
        using var f = new ScanFixture();
        Stored(f, Long, "a-password");
        var ghp = DetectionTests.Ghp;
        var (items, _) = Scan(f, $"password: {Long}\n# {ghp} {Long}\n", Long, ghp);
        Assert.Equal([Elsewhere(2, "(comment)", "a-password")], items.Where(i => i.Line == 2));
    }

    [Fact]
    public void SkipsHandledSpans()
    {
        using var f = new ScanFixture();
        var (items, _) = Scan(f, $"password: {Long}\nsecret: |\n  {Long} and more\n", Long);
        Assert.DoesNotContain(items, i => i.Reason == ItemReasons.Elsewhere);
        Assert.Contains(items, i => i.Line == 2 && i.Reason == ItemReasons.Block);
    }

    [Fact]
    public void MarkerSpanSkipped()
    {
        using var f = new ScanFixture();
        var (items, _) = Scan(f, $"old: \"\"  # tswap: {Long}\npassword: {Long}\n", Long);
        Assert.DoesNotContain(items, i => i.Reason == ItemReasons.Elsewhere);
    }

    [Fact]
    public void CapabilityUrlWithStoredValue()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9storedvalue", "ingest", "stored");
        var (items, _) = Scan(f, "alerts: https://ntfy.sh/Zq9storedvalue\n", "Zq9storedvalue");
        Assert.Equal("converted", Assert.Single(items).Action);
    }

    [Fact]
    public void SetAsideValue()
    {
        using var f = new ScanFixture();
        ExtractVaultTests.SetAsideOn(f, "db-pass", aside: "abc-set-aside-1", current: "abc-current-1");
        var (items, _) = Scan(f, "note: abc-set-aside-1\n", "abc-set-aside-1", "abc-current-1");
        Assert.Equal([Elsewhere(1, "note", "db-pass")], items);
    }

    [Fact]
    public void Encoded_PercentInValue()
    {
        using var f = new ScanFixture();
        Stored(f, Long, "a-password");
        var (items, _) = Scan(f, $"password: {Long}\nnote: hunter2%2Dlong\n", Long);
        Assert.Equal([Converted(), Elsewhere(2, "note", "a-password")], items);
    }

    [Fact]
    public void Encoded_PercentInComment()
    {
        using var f = new ScanFixture();
        Stored(f, Long, "a-password");
        var (items, _) = Scan(f, $"password: {Long}\n# was hunter2%2Dlong\n", Long);
        Assert.Equal([Converted(), Elsewhere(2, "(comment)", "a-password")], items);
    }

    [Fact]
    public void Encoded_PercentInKey()
    {
        using var f = new ScanFixture();
        Stored(f, Long, "a-password");
        var (items, _) = Scan(f, $"password: {Long}\nhunter2%2Dlong: 1\n", Long);
        Assert.Equal([Converted(), Elsewhere(2, "[key]", "a-password")], items);
    }

    [Fact]
    public void Encoded_FormatCharacter()
    {
        using var f = new ScanFixture();
        Stored(f, Long, "a-password");
        var (items, _) = Scan(f, $"password: {Long}\nnote: \"see hunter2\\u200C-long\"\n", Long);
        Assert.Equal([Converted(), Elsewhere(2, "note", "a-password")], items);
    }

    [Fact]
    public void Encoded_ShortPercent()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("ab12", "ingest", "short");
        var (items, _) = Scan(f, "note: x ab%312 y\n");
        Assert.Equal([Elsewhere(1, "note", "short")], items);
    }

    [Fact]
    public void FoldedValue()
    {
        using var f = new ScanFixture();
        Stored(f, "hunter2-long-value", "a-password");
        var (items, _) = Scan(f, "password: hunter2-long-value\nnote: >\n  hunter2-long\n  -value\n", "hunter2-long-value");
        Assert.Equal([Converted(), Elsewhere(2, "note", "a-password")], items);
    }

    [Fact]
    public void HitAfterLastToken()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("...", "ingest", "dots");
        var (items, _) = Scan(f, "a: 1\n...\n");
        Assert.Equal([Elsewhere(1, "a", "dots")], items);
    }

    [Fact]
    public void HitInATokenlessFile()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("...", "ingest", "dots");
        var (items, _) = Scan(f, "---\n...\n");
        Assert.Equal([Elsewhere(1, "(root)", "dots")], items);
    }

    [Fact]
    public void NoCopyEqualToSource()
    {
        using var f = new ScanFixture();
        var calls = 0;
        ElsewhereScan.MatchesForTests = () => calls++;
        try
        {
            f.Write("a.yaml", $"password: {Long}\nnote: plain\n");
            f.Run("--dry-run", "a.yaml");
        }
        finally
        {
            ElsewhereScan.MatchesForTests = null;
        }
        // Two matchers over the raw text and four scalars (two keys, two values): no copy differs from its source.
        Assert.Equal(2 * (1 + 4), calls);
    }

    [Fact]
    public void CrossTokenHit()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("ab: cd", "ingest", "pair");
        var (items, _) = Scan(f, "ab: cd\n", "ab: cd");
        var row = Assert.Single(items);
        Assert.Equal((1, "[key]", ItemReasons.Elsewhere, "pair"), (row.Line, row.KeyPath, row.Reason, row.Name));
    }

    [Fact]
    public void InsideConvertedSpan()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("ab12", "ingest", "short");
        var (items, _) = Scan(f, "password: \"xab12y-long-value\"\n", "xab12y-long-value");
        Assert.Equal("converted", Assert.Single(items).Action);
    }

    [Fact]
    public void Exit3()
    {
        using var f = new ScanFixture();
        Stored(f, Long, "a-password");
        var (_, run) = Scan(f, $"password: {Long}\n# was {Long}\n", Long);
        Assert.Equal(3, run.Exit);
    }
}
