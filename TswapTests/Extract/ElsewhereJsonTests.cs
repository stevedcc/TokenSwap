using System.Text;
using System.Text.Json;
using SecretLocator;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B4b (#171), Task 2: <c>elsewhere</c> in JSON (D7): a stored or planned value inside a larger string, a key or a
/// JSONC comment, found over the raw text, every decoded scalar and comment and their decoded copies, with character
/// spans; the skip of whole markers with the <c>json</c> word only; and a string that can't be decoded, with no other
/// item, reported suspicious. Every row asserts that no output holds a value (I4).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ElsewhereJsonTests
{
    /// <summary>HL: 18 characters.</summary>
    private const string Hl = "hunter2-long-value";

    /// <summary>
    /// Brief B5f (#557), item A: only a secret-like value's repeats are listed, so these rows store their value in the vault
    /// first, under the name the run would give it (the vault's value is secret-like; the rows still see the scan itself).
    /// </summary>
    private static void Stored(ScanFixture f, string value, string name) => f.Machine.Ok(value, "ingest", name);

    private sealed record Row(int Line, string KeyPath, string Action, string? Reason, string? Name);

    private static (List<Row> Items, (int Exit, string Out, string Err) Run) Scan(ScanFixture f, string text, string name = "a.json", params string[] values)
    {
        File.WriteAllBytes(Path.Combine(f.Root, name), Encoding.UTF8.GetBytes(text));
        var run = f.Run("--dry-run", name);
        var (_, json, _) = f.Run("--dry-run", "--json", name);
        ExtractVaultTests.NoValue((run.Exit, run.Out + json, run.Err), "elsewhere json", [Hl, .. values]);
        var items = ScanFixture.Items(JsonDocument.Parse(json).RootElement)
            .Select(i => new Row(i.GetProperty("line").GetInt32(), i.GetProperty("keyPath").GetString()!, i.GetProperty("action").GetString()!,
                i.TryGetProperty("reason", out var r) ? r.GetString() : null, i.TryGetProperty("name", out var n) ? n.GetString() : null))
            .ToList();
        return (items, run);
    }

    private static Row Elsewhere(int line, string keyPath, string name) => new(line, keyPath, "left-in-place", ItemReasons.Elsewhere, name);

    private static Row Suspicious(int line, string keyPath) => new(line, keyPath, "suspicious", null, null);

    /// <summary>The converted item of line 1 (<c>password</c>, or the key given).</summary>
    private static Row Converted(string key = "password") => new(1, key, "converted", null, "a-" + key);

    [Fact]
    public void InLargerString()
    {
        using var f = new ScanFixture();
        Stored(f, Hl, "a-password");
        var (items, run) = Scan(f, $"{{\"password\": \"{Hl}\", \"cmd\": \"login {Hl} now\"}}");
        Assert.Equal([Converted(), Elsewhere(1, "cmd", "a-password")], items);
        Assert.Equal(3, run.Exit);
    }

    [Fact]
    public void EscapedSpelling()
    {
        // The file holds \u002d for '-': the decoded scalar holds the value, and so does the raw text once decoded (#538).
        using var f = new ScanFixture();
        Stored(f, Hl, "a-password");
        var (items, run) = Scan(f, $"{{\"password\": \"{Hl}\", \"note\": \"see hunter2\\u002dlong-value\"}}");
        Assert.Equal([Converted(), Elsewhere(1, "note", "a-password")], items);
        Assert.Equal(3, run.Exit);
    }

    /// <summary>#541: a whole value that repeats the secret in an escaped spelling is converted too (rule F), under one name.</summary>
    [Fact]
    public void EscapedSpelling_WholeValue()
    {
        using var f = new ScanFixture();
        Stored(f, Hl, "a-password");
        var (items, run) = Scan(f, $"{{\"password\": \"{Hl}\", \"note\": \"hunter2\\u002dlong-value\"}}");
        Assert.Equal([Converted(), new Row(1, "note", "converted", null, "a-password")], items);
        Assert.Equal(0, run.Exit);
    }

    /// <summary>#541: byte offsets as characters: repeats after text of two, three and four bytes a character are found at their own values.</summary>
    [Fact]
    public void AfterNonAsciiText()
    {
        using var f = new ScanFixture();
        Stored(f, Hl, "a-password");
        var (items, run) = Scan(f, $"{{\"password\": \"{Hl}\",\n\"é\": \"ü€😀\", \"cmd\": \"€ {Hl} 😀\", \"z\": 1, // é€😀 {Hl}\n\"ok\": \"é\"}}", "a.jsonc");
        Assert.Equal([Converted(), Elsewhere(2, "cmd", "a-password"), Elsewhere(2, "(comment)", "a-password")], items);
        Assert.Equal(3, run.Exit);
    }

    [Fact]
    public void SlashEscape()
    {
        using var f = new ScanFixture();
        Stored(f, "a/b-long-value", "a-password");
        var (items, _) = Scan(f, "{\"password\": \"a/b-long-value\", \"u\": \"https:\\/\\/x\\/a\\/b-long-value\"}", values: "a/b-long-value");
        Assert.Equal([Converted(), Elsewhere(1, "u", "a-password")], items);
    }

    [Fact]
    public void InComment()
    {
        using var f = new ScanFixture();
        Stored(f, Hl, "a-password");
        var (items, run) = Scan(f, $"{{\"password\": \"{Hl}\" // was {Hl}\n}}", "a.jsonc");
        Assert.Equal([Converted(), Elsewhere(1, "(comment)", "a-password")], items);
        Assert.Contains("  \u26A0 a-password: repeated 1 time elsewhere (line 1): plaintext secret would be left in place (would be stored).", run.Out);
    }

    [Fact]
    public void InKey()
    {
        using var f = new ScanFixture();
        Stored(f, Hl, "a-password");
        var (items, _) = Scan(f, $"{{\"password\": \"{Hl}\", \"{Hl}-x\": 1}}");
        Assert.Equal([Converted(), Elsewhere(1, "[key]", "a-password")], items);
    }

    [Fact]
    public void PercentInValue()
    {
        using var f = new ScanFixture();
        Stored(f, Hl, "a-password");
        var (items, _) = Scan(f, $"{{\"password\": \"{Hl}\", \"n\": \"hunter2%2Dlong-value\"}}");
        Assert.Equal([Converted(), Elsewhere(1, "n", "a-password")], items);
    }

    [Fact]
    public void VaultValue()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-storedvalue", "ingest", "stored");
        var (items, _) = Scan(f, "{\"n\": \"x Zq9-storedvalue y\"}", values: "Zq9-storedvalue");
        Assert.Equal([Elsewhere(1, "n", "stored")], items);
    }

    [Fact]
    public void Short_WholeTokenOnly()
    {
        using var f = new ScanFixture();
        Stored(f, "1234", "a-pin");
        var (items, _) = Scan(f, "{\"pin\": 1234, \"port\": 81234, \"n\": \"a 1234 b\"}");
        Assert.Equal([Converted("pin"), Elsewhere(1, "n", "a-pin")], items);
    }

    [Fact]
    public void SkipsConverted()
    {
        using var f = new ScanFixture();
        var (items, run) = Scan(f, $"{{\"password\": \"{Hl}\"}}");
        Assert.Equal([Converted()], items);
        Assert.Equal(0, run.Exit);
    }

    [Fact]
    public void MarkerSpanSkipped()
    {
        // A marker with the json word whose name equals the planned value.
        using var f = new ScanFixture();
        var (items, run) = Scan(f, $"{{\"password\": \"{Hl}\", \"a\": \"# tswap: {Hl}:json\"}}");
        Assert.Equal([Converted()], items);
        Assert.Equal(0, run.Exit);
    }

    [Fact]
    public void MarkerSpanSkipped_OnlyJsonWord()
    {
        // D7: a wordless whole marker (no K key) and a marker-shaped comment are not skipped (fail-safe).
        using var f = new ScanFixture();
        Stored(f, Hl, "a-password");
        var (items, run) = Scan(f, $"{{\"password\": \"{Hl}\", \"a\": \"# tswap: {Hl}\",\n \"b\": 1 // # tswap: {Hl}\n}}", "a.jsonc");
        Assert.Equal([Converted(), Elsewhere(1, "a", "a-password"), Elsewhere(2, "(comment)", "a-password")], items);
        Assert.Equal(3, run.Exit);
    }

    [Fact]
    public void Undecodable_NoHit()
    {
        using var f = new ScanFixture();
        f.Machine.Ok(Hl, "ingest", "stored");
        var (items, run) = Scan(f, "{\"note\": \"\\u0068unter3-long-value\\ud800\"}");
        Assert.Equal([Suspicious(1, "note")], items);
        Assert.Equal(2, run.Exit);
        Assert.Contains("  ? line 1  note", run.Out);
    }

    /// <summary>#538: a stored value spelled with escapes in a string that can't be decoded is found in the raw text, and named.</summary>
    [Fact]
    public void Undecodable_AnEscapedStoredValue_IsElsewhere()
    {
        using var f = new ScanFixture();
        f.Machine.Ok(Hl, "ingest", "stored");
        var (items, run) = Scan(f, "{\"note\": \"\\u0068unter2-long-value\\ud800\"}");
        Assert.Equal([Elsewhere(1, "note", "stored")], items);
        Assert.Equal(3, run.Exit);
    }

    /// <summary>#538: escapes are decoded once, so a value escaped twice isn't named (#539); the string is only suspicious, as any like it.</summary>
    [Fact]
    public void AValueEscapedTwice_IsNotElsewhere()
    {
        using var f = new ScanFixture();
        f.Machine.Ok(Hl, "ingest", "stored");
        var (items, _) = Scan(f, "{\"note\": \"\\\\u0068unter2-long-value\"}");
        Assert.Equal([Suspicious(1, "note")], items);
    }

    [Fact]
    public void Undecodable_Key()
    {
        using var f = new ScanFixture();
        var (items, run) = Scan(f, "{\"\\ud800x\": 1}");
        Assert.Equal([Suspicious(1, "[key]")], items);
        Assert.Equal(2, run.Exit);
    }

    [Fact]
    public void Undecodable_UnderK()
    {
        using var f = new ScanFixture();
        var (items, _) = Scan(f, "{\"password\": \"\\ud800\"}");
        Assert.Equal([new Row(1, "password", "left-in-place", ItemReasons.NotStorable, null)], items);
    }

    [Fact]
    public void Undecodable_RawHit()
    {
        using var f = new ScanFixture();
        Stored(f, Hl, "a-password");
        var (items, run) = Scan(f, $"{{\"password\": \"{Hl}\", \"n\": \"{Hl}\\ud800\"}}");
        Assert.Equal([Converted(), Elsewhere(1, "n", "a-password")], items);
        Assert.Equal(3, run.Exit);
    }

    [Fact]
    public void CrossTokenHit()
    {
        // The stored value spans a key, its colon and a value: it maps to the token holding its first character.
        const string value = "abcdefgh\": \"ijklmnop";
        using var f = new ScanFixture();
        f.Machine.Ok(value, "ingest", "stored");
        var (items, run) = Scan(f, "{\"abcdefgh\": \"ijklmnop\"}", values: value);
        Assert.Equal([Elsewhere(1, "[key]", "stored")], items);
        Assert.Equal(3, run.Exit);
    }

    [Fact]
    public void Exit3()
    {
        using var f = new ScanFixture();
        Stored(f, Hl, "a-password");
        var (items, run) = Scan(f, $"{{\"password\": \"{Hl}\",\n  \"note\": \"x {Hl} y\"\n}}");
        Assert.Equal([Converted(), Elsewhere(2, "note", "a-password")], items);
        Assert.Equal(3, run.Exit);
        Assert.Contains("  \u26A0 a-password: repeated 1 time elsewhere (line 2): plaintext secret would be left in place (would be stored).", run.Out);
    }
}
