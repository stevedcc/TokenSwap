using System.Text;
using System.Text.Json;
using SecretLocator;
using Xunit;
using static TswapTests.Extract.ExtractVaultTests;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3a (#171), Task 2: rule F (a scalar holding a stored or planned value) and redaction by stored values (D4).
/// The vault holds <c>stored</c> = <c>Zq9-storedvalue</c>. Every row asserts that no output holds a value (I4).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class RuleFTests
{
    private const string Stored = "Zq9-storedvalue";

    private static ScanFixture Vault()
    {
        var f = new ScanFixture();
        f.Machine.Ok(Stored, "ingest", "stored");
        return f;
    }

    /// <summary>The JSON report's items as (keyPath, action, reason, name, reused).</summary>
    private static List<(string KeyPath, string Action, string? Reason, string? Name, string? Reused)> Items(JsonElement report) =>
        [.. ScanFixture.Items(report).Select(i => (
            i.GetProperty("keyPath").GetString()!,
            i.GetProperty("action").GetString()!,
            i.TryGetProperty("reason", out var r) ? r.GetString() : null,
            i.TryGetProperty("name", out var n) ? n.GetString() : null,
            i.TryGetProperty("reused", out var u) ? u.GetString() : null))];

    private static (int Exit, string Out, string Err) Both(ScanFixture f, out JsonElement json, params string[] args)
    {
        var run = f.Run(["--dry-run", .. args]);
        var (_, stdout, _) = f.Run(["--dry-run", "--json", .. args]);
        json = JsonDocument.Parse(stdout).RootElement.Clone();
        NoValue((run.Exit, run.Out + stdout, run.Err), "both");
        return run;
    }

    private static void NoValue((int Exit, string Out, string Err) run, string row, params string[] values) =>
        ExtractVaultTests.NoValue(run, row, [Stored, .. values]);

    [Fact]
    public void F_Vault_HarmlessKey()
    {
        using var f = Vault();
        f.Write("a.yaml", $"note: {Stored}\n");

        var run = Both(f, out var json, "a.yaml");

        Assert.Equal(0, run.Exit);
        Assert.Equal([("note", "converted", null, "stored", "vault")], Items(json));
    }

    [Fact]
    public void F_Planned_HarmlessKey()
    {
        using var f = Vault();
        f.Write("a.yaml", "password: p4ss-run-value\nnote: p4ss-run-value\n");

        var run = Both(f, out var json, "a.yaml");

        Assert.Equal(0, run.Exit);
        Assert.Equal([("password", "converted", null, "a-password", "new"), ("note", "converted", null, "a-password", "run")], Items(json));
        NoValue(run, "planned", "p4ss-run-value");
    }

    [Fact]
    public void F_UnderEachExclusion()
    {
        using var f = Vault();
        f.Rules.WithFile("{\"exclude_keys\": [\"skipme\"]}");
        f.Write("a.yaml", $"existing_x: {Stored}\nskipme: {Stored}\n");

        var run = Both(f, out var json, "a.yaml");

        Assert.Equal(3, run.Exit);
        Assert.Equal([("existing_x", "left-in-place", "excluded-shape", "stored", "vault"), ("skipme", "left-in-place", "excluded-shape", "stored", "run")],
            Items(json));
    }

    [Fact]
    public void F_UnderValueExclusion()
    {
        using var f = Vault();
        f.Machine.Ok("${X}", "ingest", "templated");
        f.Write("a.yaml", "note: ${X}\n");

        var run = Both(f, out var json, "a.yaml");

        Assert.Equal(3, run.Exit);
        // Brief B5g (#557), item 1: a short vault value repeated with no hit of its own is listed (elsewhere), not stored again.
        Assert.Equal([("note", "left-in-place", "elsewhere", "templated", null)], Items(json));

        // The final review's fix 3: a long one keeps the outcome before item 1 (stored, left in place: excluded-shape).
        f.Machine.Ok("${LONG_TEMPLATED_VALUE}", "ingest", "templated-long");
        f.Write("b.yaml", "note: ${LONG_TEMPLATED_VALUE}\n");
        var longRun = Both(f, out var longJson, "b.yaml");
        Assert.Equal(3, longRun.Exit);
        ExtractVaultTests.NoValue(longRun, "long value exclusion", "${LONG_TEMPLATED_VALUE}");
        Assert.Equal([("note", "left-in-place", "excluded-shape", "templated-long", "vault")], Items(longJson));
    }

    [Fact]
    public void F_Key()
    {
        using var f = Vault();
        f.Write("a.yaml", $"{Stored}: 1\n");

        var run = Both(f, out var json, "a.yaml");

        Assert.Equal(3, run.Exit);
        Assert.Equal([("[key]", "left-in-place", "key", "stored", "vault")], Items(json));
        Assert.Contains("  ⚠ line 1  [key] -> stored: plaintext secret would be left in place (would be stored).", run.Out);
    }

    [Fact]
    public void F_NotForSetAside()
    {
        using var f = Vault();
        SetAsideOn(f, "db-pass", aside: "abc-set-aside-1", current: "abc-current-1");
        f.Write("a.yaml", "note: abc-set-aside-1\n");

        var run = Both(f, out var json, "a.yaml");

        // No F item: Task 6's elsewhere scan finds it, naming the secret it was set aside on.
        Assert.Equal(3, run.Exit);
        Assert.Equal([("note", "left-in-place", "elsewhere", "db-pass", null)], Items(json));
        NoValue(run, "set aside", "abc-set-aside-1", "abc-current-1");
    }

    [Fact]
    public void Redact_KeyContainingStored()
    {
        using var f = Vault();
        f.Write("a.yaml", $"a{Stored}b: {{password: x}}\n");

        var run = Both(f, out var json, "a.yaml");

        // The key holding the stored value is also an elsewhere item (Task 6, D8).
        Assert.Equal([("[key]", "left-in-place", "elsewhere", "stored", null), ("[key].password", "left-in-place", "flow", "a-key-password", "new")],
            Items(json));
    }

    [Fact]
    public void Redact_StoredBase64InKey()
    {
        using var f = Vault();
        var key = Convert.ToBase64String(Encoding.UTF8.GetBytes(Stored));
        f.Write("a.yaml", $"{key}:\n  password: x\n");

        var run = Both(f, out var json, "a.yaml");

        Assert.Equal([("[key]", "left-in-place", "elsewhere", "stored", null), ("[key].password", "converted", null, "a-key-password", "new")], Items(json));
        NoValue(run, "base64 key", key);
    }

    /// <summary>
    /// The stated residual (D4): tswap has no plaintext of a stored value to fold, so a key holding it in another case
    /// prints as it is.
    /// </summary>
    [Fact]
    public void Redact_Residual_OtherCase()
    {
        using var f = Vault();
        f.Write("a.yaml", "ZQ9-STOREDVALUE-x:\n  password: Pw7-other-value\n");

        Both(f, out var json, "a.yaml");

        Assert.Equal([("ZQ9-STOREDVALUE-x.password", "converted", null, "a-zq9-storedvalue-x-password", "new")], Items(json));
    }

    private static List<string> Suggested(JsonElement report) =>
        [.. report.GetProperty("possiblySettings").EnumerateArray().Select(s => s.GetProperty("keyPath").GetString()!)];

    [Fact]
    public void NeverSuggest_VaultF()
    {
        using var f = Vault();
        f.Machine.Ok("https://auth.example.com/token", "ingest", "auth-url");
        f.Write("a.yaml", "client:\n  token_url: https://auth.example.com/token\n  client_secret: Zq9-other-secret\n");

        Both(f, out var json, "a.yaml");

        Assert.Equal([("client.token_url", "converted", null, "auth-url", "vault"),
            ("client.client_secret", "converted", null, "a-client-client_secret", "new")], Items(json));
        Assert.Empty(Suggested(json));
    }

    [Fact]
    public void NeverSuggest_VaultContainment()
    {
        using var f = Vault();
        f.Machine.Ok("ourcorp", "ingest", "corp");
        // The brief's row (no setting shape, so never a candidate), and a shaped one holding a stored value.
        f.Write("a.yaml", $"client:\n  token_type: bearer-{Stored}\n  token_url: https://ourcorp.example.com/token\n  client_secret: Zq9-other-secret\n");

        var run = Both(f, out var json, "a.yaml");

        Assert.Empty(Suggested(json));
        NoValue(run, "containment", "ourcorp");
    }

    [Fact]
    public void F_RunWide_Order()
    {
        using var f = Vault();
        f.Write("a.yaml", "password: p4ss-run-value\n");
        f.Write("b.yaml", "note: p4ss-run-value\n");

        Both(f, out var ab, "a.yaml", "b.yaml");
        Both(f, out var ba, "b.yaml", "a.yaml");

        static List<(string, string, string?)> ByFile(JsonElement report) =>
            [.. ScanFixture.Items(report).Select(i => (i.GetProperty("path").GetString()!, i.GetProperty("action").GetString()!, i.GetProperty("name").GetString()))
                .OrderBy(i => i.Item1, StringComparer.Ordinal)];
        Assert.Equal([("a.yaml", "converted", "a-password"), ("b.yaml", "converted", "a-password")], ByFile(ab));
        Assert.Equal(ByFile(ab).Select(i => (i.Item1, i.Item2)), ByFile(ba).Select(i => (i.Item1, i.Item2)));
        Assert.Single(ByFile(ba).Select(i => i.Item3).Distinct());
    }

    [Fact]
    public void F_CapabilityCause()
    {
        using var f = Vault();
        f.Machine.Ok("https://ntfy.sh/our-team", "ingest", "alerts");
        f.Write("a.yaml", "note: https://ntfy.sh/our-team\n");

        var run = Both(f, out var json, "a.yaml");

        Assert.Equal([("note", "converted", null, "alerts", "vault")], Items(json));
        Assert.False(ScanFixture.Items(json)[0].TryGetProperty("cause", out _), "a capability-url cause on a stored value");
        Assert.DoesNotContain("capability URL", run.Out);
        NoValue(run, "capability", "ntfy.sh/our-team");
    }

    [Fact]
    public void F_Generated()
    {
        using var f = Vault();
        var cases = EvilValues.Cases.Where(c => c.Value.TrimEnd().Length is > 0 and <= EvilValues.MaxLength && !c.Value.Contains('\0')).ToList();
        var lines = new StringBuilder();
        for (var i = 0; i < cases.Count; i++)
        {
            var stored = cases[i].Value.TrimEnd();
            f.Machine.Ok(cases[i].Value, "ingest", $"case-{i}");
            lines.Append($"note{i}: \"{TswapCore.Apply.EscapeForDoubleQuotes(stored)}\"\n");
        }
        f.Write("a.yaml", lines.ToString());

        var run = Both(f, out var json, "a.yaml");

        var items = Items(json);
        Assert.Equal(cases.Count, items.Count);
        for (var i = 0; i < cases.Count; i++)
        {
            // Brief B5g (#557), item 1: a short or all-digit value (no hit but F) is listed, not converted.
            // #580: the one such case by name, not by the predicate the code under test uses.
            if (cases[i].Name is "one-character")
            {
                Assert.True(items[i].Reason == "elsewhere" && items[i].Reused is null, $"case {cases[i].Name}: a short repeat not listed");
                Assert.True(items[i].Name == $"case-{i}", $"case {cases[i].Name}: another name");
                continue;
            }
            Assert.True(items[i].Reused == "vault", $"case {cases[i].Name}: not reused from the vault");
            Assert.True(items[i].Name == $"case-{i}", $"case {cases[i].Name}: another name");
            Assert.True(items[i].Action == "converted" || items[i].Reason is "marker-text" or "excluded-shape", $"case {cases[i].Name}: {items[i].Reason}");
        }
        Assert.True(items.Count(i => i.Action == "converted") >= cases.Count / 2, "most cases converted");
        foreach (var c in cases.Where(c => c.Value.TrimEnd().Length >= 6))
            Assert.True(!run.Out.Contains(c.Value.TrimEnd(), StringComparison.Ordinal) && !run.Err.Contains(c.Value.TrimEnd(), StringComparison.Ordinal),
                $"case {c.Name}: printed");
    }
}
