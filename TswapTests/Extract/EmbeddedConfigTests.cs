using System.Text.Json;
using SecretLocator;
using TswapCli;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5c Task 5 (#557 finding 5), D5: a literal or folded block that reads as configuration and holds a key that may
/// name a secret is one suspicious item (<c>embedded</c>), fail-closed; its text is never printed. Every value is a marker;
/// output is checked with <c>Assert.True</c>, never compared with Assert.Equal.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class EmbeddedConfigTests
{
    private const string V = "B5C-VAL-7a8b9c0d";

    private sealed record Scan((int Exit, string Out, string Err) Json, (int Exit, string Out, string Err) Text, JsonElement Report)
    {
        public List<JsonElement> Items => ScanFixture.Items(Report);
    }

    private static Scan DryRun(ScanFixture f, string yaml, string row, params string[] hidden)
    {
        f.Write("values.yaml", yaml);
        var json = f.Run("--dry-run", "--json", "values.yaml");
        var text = f.Run("--dry-run", "values.yaml");
        foreach (var run in new[] { json, text })
            ExtractVaultTests.NoValue(run, row, hidden);
        return new Scan(json, text, JsonDocument.Parse(json.Out).RootElement.Clone());
    }

    /// <summary>Every inner line of a block (trimmed), for the no-text check.</summary>
    private static IEnumerable<string> InnerLines(string block) =>
        block.Replace("\r\n", "\n").Split('\n').Skip(1).Select(l => l.Trim()).Where(l => l.Length > 3);

    // ---------------------------------------------------------------- flagged

    public static TheoryData<string, string, string, string[]> Flagged => new()
    {
        // row, yaml, the outer key path, inner keys (never printed)
        { "keycloak", $"extraEnv: |\n  - name: KC_SPI_TRUSTSTORE_PASSWORD\n    value: {V}\n", "extraEnv", ["KC_SPI_TRUSTSTORE_PASSWORD"] },
        { "one line, pass 1", $"extraConfig: |\n  password: {V}\n", "extraConfig", [] },
        { "keycloak CRLF", $"extraEnv: |\r\n  - name: KC_SPI_TRUSTSTORE_PASSWORD\r\n    value: {V}\r\n", "extraEnv", ["KC_SPI_TRUSTSTORE_PASSWORD"] },
        { "ini, ${VAR:-default}", "configuration: |\n  [db]\n  password = ${PASSWORD:-real-secret}\n", "configuration", ["real-secret"] },
        { "prometheus", $"alertmanager.yml: |\n  global:\n    smtp_auth_password: {V}\n", "alertmanager\\.yml", ["smtp_auth_password"] },
        { "ini, spaced =", $"configuration: |\n  [database]\n  password = {V}\n", "configuration", [] },
        { "properties", $"application: |\n  spring.datasource.password = {V}\n  other = x\n", "application", ["spring.datasource.password"] },
        { "folded", $"extra: >\n  password: {V}\n  other: x\n", "extra", [] },
        { "templated", $"extraEnvVars: |\n  {{{{- if .Values.x }}}}\n  - name: X_TOKEN\n    value: {V}\n  {{{{- end }}}}\n", "extraEnvVars", ["X_TOKEN"] },
        { "embedded Secret", $"manifest: |\n  kind: Secret\n  stringData:\n    url: {V}\n", "manifest", [] },
        // Owner decision 2026-12-14 (GLM M1): template-only lines count toward pass 2's gate.
        { "templated, one static line", $"extraConfig: |\n  {{{{- if .Values.x }}}}\n  DB_PASSWORD: {V}\n  {{{{- end }}}}\n", "extraConfig", ["DB_PASSWORD"] },
        // Owner decision 2026-12-14 (GLM M2): pass 2's silencers spare a real secret beside silenced lines.
        { "ini, silenced lines beside a secret", $"configuration: |\n  [db]\n  auth_mode = saml\n  password = changeme\n  token_ttl = 300\n  max_tokens = 300\n  api_key = {V}\n", "configuration", ["api_key"] },
        { "ini, one quote", "configuration: |\n  [db]\n  user = app\n  password = \"\n", "configuration", [] },
    };

    [Theory]
    [MemberData(nameof(Flagged))]
    public void Flagged_OneSuspiciousItem_NoTextPrinted(string row, string yaml, string keyPath, string[] innerKeys)
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, yaml, row, [V, .. innerKeys, .. InnerLines(yaml)]);
        var item = Assert.Single(scan.Items);
        Assert.True(item.GetProperty("line").GetInt32() == 1 && item.GetProperty("column").GetInt32() == yaml.IndexOf(yaml.Contains(": |") ? '|' : '>') + 1,
            row + ": the block's line and column");
        Assert.True(EnvEntriesTests.S(item, "action") == "suspicious" && EnvEntriesTests.S(item, "reason") == EmbeddedConfig.Reason, row + ": suspicious, embedded");
        Assert.True(EnvEntriesTests.S(item, "keyPath") == keyPath, row + ": the outer key path only");
        Assert.True(scan.Json.Exit == 2 && scan.Text.Exit == 2, row + ": exit 2");
        Assert.True(scan.Text.Out.Contains("a text block that reads as configuration holds a key that may name a secret; nothing in it would be stored.",
            StringComparison.Ordinal), row + ": the embedded line");
    }

    // ---------------------------------------------------------------- not flagged

    public static TheoryData<string, string, string> NotFlagged => new()
    {
        // row, yaml, the items expected ("" none; else action|reason)
        { "a quoted template", "extraEnv: |\n  - name: KC_SPI_TRUSTSTORE_PASSWORD\n    value: \"{{ .Values.x | quote }}\"\n", "" },
        { "a template, pass 2", "extraEnvVars: |\n  {{- if .Values.x }}\n  - name: X_TOKEN\n    value: {{ .Values.x | quote }}\n  {{- end }}\n", "" },
        { "${VAR}", "config: |\n  password: ${DB_PASSWORD}\n  user: app\n", "" },
        { "\"${VAR}\"", "config: |\n  password: \"${DB_PASSWORD}\"\n  user: app\n", "" },
        { "key exclusions", "configuration: |\n  [db]\n  password_file = /run/secrets/db\n  existing_secret = my-secret\n", "" },
        { "prose", "description: |\n  This chart sets up a database.\n  See the docs.\n", "" },
        { "prose with Password:", "notes: |\n  This chart sets up a database.\n  Password: see below\n  See the docs for more.\n", "" },
        { "a comment line", "config: |\n  # Set password: see docs\n  mode: batch\n  level: info\n", "" },
        { "one line, not config", "note: |\n  see the docs\n", "" },
        { "ini, empty quotes", "configuration: |\n  [db]\n  user = app\n  password = \"\"\n", "" },
        { "a block under password:", $"password: |\n  {V}\n", "left-in-place|block" },
        { "V on the outer block", $"application: |\n  spring.datasource.password={V}\n", "left-in-place|block" },
        { "templated, one non-secret line", "extraConfig: |\n  {{- if .Values.x }}\n  MODE: batch\n  {{- end }}\n", "" },
        // Owner decision 2026-12-14 (GLM M2): pass 2 applies pass 1's K-only silencers (and B5b's setting rule).
        { "templated, AUTH_MODE: saml", "extraEnv: |\n  {{- if .Values.x }}\n  AUTH_MODE: saml\n  {{- end }}\n", "" },
        { "templated, AUTH_PROTOCOL: saml", "extraEnv: |\n  {{- if .Values.x }}\n  AUTH_PROTOCOL: saml\n  {{- end }}\n", "" },
        { "templated, TOKEN_TTL: 300", "extraEnv: |\n  {{- if .Values.x }}\n  TOKEN_TTL: 300\n  {{- end }}\n", "" },
        { "templated, MAX_TOKENS: 300", "extraEnv: |\n  {{- if .Values.x }}\n  MAX_TOKENS: 300\n  {{- end }}\n", "" },
        { "ini, password = changeme", "configuration: |\n  [db]\n  password = changeme\n", "" },
        { "only non-secret keys", "config: |\n  mode: batch\n  level: info\n", "" },
        // Owner decision 2026-12-15 (GLM M1 on B5e): a value made only of * . # ? - _ is a placeholder, not counted.
        { "ini, password = -", "configuration: |\n  [db]\n  user = app\n  password = -\n", "" },
        { "ini, password = ***", "configuration: |\n  [db]\n  user = app\n  password = ***\n", "" },
        { "one line, pass 1, password: ...", "extraConfig: |\n  password: \"...\"\n", "" },
    };

    [Theory]
    [MemberData(nameof(NotFlagged))]
    public void NotFlagged_AsEmbedded(string row, string yaml, string expected)
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, yaml, row, V);
        var outcomes = string.Join(";", scan.Items.Select(i => $"{EnvEntriesTests.S(i, "action")}|{EnvEntriesTests.S(i, "reason")}"));
        Assert.True(outcomes == expected, row + ": " + (expected.Length == 0 ? "no item" : expected));
    }

    /// <summary>
    /// Brief B5e (#557) item 4 (MiMo M2 on B5c): pass 2 judges an inner key at the inner path, as pass 1 does, so a PIN or
    /// capability word on the outer key (not itself a key-word hit) no longer turns off the setting silence. Every row is
    /// judged by D5's second pass (template lines or an INI section header).
    /// </summary>
    [Theory]
    [InlineData("capability, templated", "signing_defaults: |\n  {{- if .Values.x }}\n  TOKEN_TTL: 300\n  {{- end }}\n")]
    [InlineData("PIN, templated", "code_settings: |\n  {{- if .Values.x }}\n  TOKEN_TTL: 300\n  {{- end }}\n")]
    [InlineData("PIN, ini", "code_settings: |\n  [auth]\n  token_ttl = 300\n")]
    [InlineData("capability, ini", "signing_defaults: |\n  [auth]\n  token_ttl = 300\n")]
    public void PassTwo_JudgesASettingAtTheInnerPath(string row, string yaml)
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, yaml, row, V);
        Assert.True(scan.Items.Count == 0, row + ": an item");
    }

    [Theory]
    [InlineData("capability, templated", $"signing_defaults: |\n  {{{{- if .Values.x }}}}\n  TOKEN_TTL: 300\n  DB_PASSWORD: {V}\n  {{{{- end }}}}\n", "signing_defaults")]
    [InlineData("PIN, ini", $"code_settings: |\n  [auth]\n  token_ttl = 300\n  password = {V}\n", "code_settings")]
    public void PassTwo_AnOuterPinOrCapabilityWord_ASecretLine_StillFlagged(string row, string yaml, string keyPath)
    {
        using var f = new ScanFixture();
        var scan = DryRun(f, yaml, row, [V, "DB_PASSWORD", .. InnerLines(yaml)]);
        var item = Assert.Single(scan.Items);
        Assert.True(EnvEntriesTests.S(item, "reason") == EmbeddedConfig.Reason && EnvEntriesTests.S(item, "keyPath") == keyPath, row + ": not the embedded item");
    }

    /// <summary>After B5b: a setting-shaped inner value is no reason to flag, and reaches no S (no inner value returned).</summary>
    [Theory]
    [InlineData("oidc: |\n  token_url: https://auth.example.com/token\n")]
    [InlineData("oidc: |\n  token_url: https://auth.example.com/token\n  token_ttl: 300\n")]
    public void Settings_AreNotCounted(string yaml)
    {
        var read = YamlScalarReader.Read(yaml);
        var block = read.Scalars.Single(s => !s.IsKey);
        var (flag, values) = EmbeddedConfig.Judge(block, yaml, ExtractRules.BuiltIn);
        Assert.False(flag);
        Assert.Empty(values);
        using var f = new ScanFixture();
        Assert.True(DryRun(f, yaml, "setting").Items.Count == 0, "no item");
    }

    // ---------------------------------------------------------------- the real run, the templates, the redaction

    private const string WithValue = $"password: Zq9-ordinary-pw\nextraEnv: |\n  - name: KC_SPI_TRUSTSTORE_PASSWORD\n    value: {V}\n";

    [Fact]
    public void RealRun_ConvertsTheValue_LeavesTheBlock()
    {
        using var f = new ScanFixture();
        var path = f.Write("values.yaml", WithValue);
        var run = f.Run("values.yaml");
        ExtractVaultTests.NoValue(run, "real run", V, "Zq9-ordinary-pw", "KC_SPI_TRUSTSTORE_PASSWORD");
        Assert.True(run.Exit == 2, "exit 2");
        var lines = File.ReadAllText(path).Split('\n');
        Assert.True(lines[0].StartsWith("password: \"\"  # tswap: ", StringComparison.Ordinal), "the value is converted");
        Assert.True(string.Join("\n", lines.Skip(1)) == string.Join("\n", WithValue.Split('\n').Skip(1)), "the block is byte-identical");
        Assert.True(run.Out.Contains("nothing in it was stored.", StringComparison.Ordinal), "the real run's wording");
        Assert.True(!run.Out.Contains("would", StringComparison.Ordinal), "no 'would' in a real run");
    }

    [Fact]
    public void Templates_Listed()
    {
        var templates = ReportTemplates.Lines.Select(TemplateForm.Template).ToHashSet();
        foreach (var real in new[] { false, true })
        {
            using var f = new ScanFixture();
            f.Write("values.yaml", WithValue);
            OutputRedaction.MarkForTests = true;
            (int Exit, string Out, string Err) run;
            try
            {
                run = real ? f.Run("values.yaml") : f.Run("--dry-run", "values.yaml");
            }
            finally
            {
                OutputRedaction.MarkForTests = false;
            }
            var lines = run.Out.Split('\n').Where(l => l.Length > 0).ToList();
            Assert.True(lines.Any(l => l.Contains("a text block that reads as configuration", StringComparison.Ordinal)), $"real {real}: the embedded line");
            foreach (var line in lines)
                Assert.True(templates.Contains(TemplateForm.Of(line)), $"real {real}: a stdout line is no template");
        }
    }

    /// <summary>
    /// Brief B5e (#557) item 1, the owner's decision of 2026-12-14 (after MiMo I1 and M1 on B5c): every inner value joins
    /// the redaction as its raw text, whatever its length (brief B6d (#580), the owner's decision of 2026-12-23: a short
    /// one as a plain member, which doesn't hide an ordinary key name), but a member shorter than 4 characters is matched
    /// without its whitespace-stripped, base64 and base64url forms, so those short encoded forms (base64 of '"' is "Ig") still redact
    /// no unrelated text: the block keeps its key path <c>configuration</c>, and an env entry <c>DIGEST_PASSWORD</c>
    /// elsewhere is named for it, not <c>-key</c>. The short value is still never printed (the block's text never is; '"'
    /// itself can't be checked as text in JSON output, so the block also holds the short <c>Q7z</c>).
    /// </summary>
    [Fact]
    public void AShortInnerValue_IsRedactedWithoutItsEncodedForms()
    {
        using var f = new ScanFixture();
        var yaml = "configuration: |\n  [db]\n  user = app\n  password = \"\n  token = Q7z\n" +
                   $"environment:\n  - DIGEST_PASSWORD={V}\n";
        var scan = DryRun(f, yaml, "short", V, "Q7z");
        var block = scan.Items.Single(i => i.GetProperty("line").GetInt32() == 1);
        Assert.True(EnvEntriesTests.S(block, "reason") == EmbeddedConfig.Reason, "the embedded item");
        Assert.True(EnvEntriesTests.S(block, "keyPath") == "configuration", "the block's key path");
        var entry = scan.Items.Single(i => i.GetProperty("line").GetInt32() == 7);
        Assert.True(EnvEntriesTests.S(entry, "action") == "converted", "the env entry is converted");
        Assert.True(EnvEntriesTests.S(entry, "keyPath") == "environment.DIGEST_PASSWORD", "the env entry's key path");
        Assert.True(EnvEntriesTests.S(entry, "name") is { } name && name.EndsWith("-environment-digest_password", StringComparison.Ordinal)
            && !name.EndsWith("-key", StringComparison.Ordinal), "named for DIGEST_PASSWORD");
    }

    /// <summary>
    /// Brief B5e (#557) item 1 (MiMo M1 on B5c): a 3-character inner value is redacted wherever a key path or name holds
    /// it. Before, <c>other.my_Q7z_token</c> printed and the item was named <c>…-other-my_q7z_token</c>.
    /// </summary>
    [Fact]
    public void AShortInnerValue_IsRedactedInKeyPathsAndNames()
    {
        using var f = new ScanFixture();
        var yaml = $"configuration: |\n  [db]\n  user = app\n  password = Q7z\nother:\n  my_Q7z_token: {V}\n";
        var scan = DryRun(f, yaml, "Q7z", V, "Q7z", "q7z");
        var block = scan.Items.Single(i => i.GetProperty("line").GetInt32() == 1);
        Assert.True(EnvEntriesTests.S(block, "reason") == EmbeddedConfig.Reason, "the embedded item");
        var item = scan.Items.Single(i => i.GetProperty("line").GetInt32() == 6);
        Assert.True(EnvEntriesTests.S(item, "action") == "converted", "the value is converted");
        Assert.True(EnvEntriesTests.S(item, "keyPath") == "other.[key]", "the key path is redacted");
        Assert.True(EnvEntriesTests.S(item, "name") is { } name && !name.Contains("q7z", StringComparison.OrdinalIgnoreCase), "the name is redacted");
        var real = f.Run("--json", "values.yaml");
        ExtractVaultTests.NoValue(real, "Q7z, real run", V, "Q7z", "q7z");
        Assert.True(f.Machine.Ok("", "names").IndexOf("q7z", StringComparison.OrdinalIgnoreCase) < 0, "no stored name holds the value");
    }

    /// <summary>
    /// Owner decision 2026-12-15 (GLM M1 on B5e): a flagged block's placeholder value (<c>-</c>) is not counted and does not
    /// join S, so another key keeps its key path and a normal generated name (not <c>…-key</c>, <c>…-key-2</c>).
    /// </summary>
    [Fact]
    public void APlaceholderInnerValue_StaysOutOfS()
    {
        using var f = new ScanFixture();
        var yaml = $"configuration: |\n  [db]\n  password = -\n  api_token = {V}\nother:\n  api_key: Zq9-other-key-77\n";
        var scan = DryRun(f, yaml, "placeholder", V, "Zq9-other-key-77");
        var block = scan.Items.Single(i => i.GetProperty("line").GetInt32() == 1);
        Assert.True(EnvEntriesTests.S(block, "reason") == EmbeddedConfig.Reason, "the embedded item");
        var item = scan.Items.Single(i => i.GetProperty("line").GetInt32() == 6);
        Assert.True(EnvEntriesTests.S(item, "action") == "converted", "the value is converted");
        Assert.True(EnvEntriesTests.S(item, "keyPath") == "other.api_key", "the key path");
        Assert.True(EnvEntriesTests.S(item, "name") is { } name && name.EndsWith("-other-api_key", StringComparison.Ordinal), "the generated name");
    }

    [Theory]
    [InlineData("as written", V)]
    [InlineData("percent-escaped", "B5C%2DVAL-7a8b9c0d")]
    public void Redaction_AKeySegmentHoldingAnInnerValue(string row, string inner)
    {
        using var f = new ScanFixture();
        var yaml = $"extraConfig: |\n  password: {inner}\nother:\n  {V}:\n    password: Zq9-other-pw\n";
        var scan = DryRun(f, yaml, row, V, inner, "Zq9-other-pw");
        Assert.True(scan.Items.Count == 2, row + ": the block and the converted value");
    }
}
