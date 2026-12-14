using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5a (#557 findings 1, 2, 8): names and key paths keep the key word, through the command. Every value is fake;
/// key paths and names are compared with <c>Assert.True</c>, so a failure never prints the actual text.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public class ExtractNamingShapesTests
{
    /// <summary>The key path and name of the item at <paramref name="line"/>, in --json and in the text report (they must agree).</summary>
    private static (string KeyPath, string? Name) At(ScanFixture f, string file, int line)
    {
        var json = ScanFixture.Items(f.Json(file)).Single(i => i.GetProperty("line").GetInt32() == line);
        var keyPath = json.GetProperty("keyPath").GetString()!;
        var name = json.TryGetProperty("name", out var n) ? n.GetString() : null;
        var (_, text, _) = f.Run("--dry-run", file);
        Assert.True(text.Contains($"line {line}  {keyPath}{(name is null ? ":" : $" -> {name}")}"), $"{file}:{line}, text report agrees");
        return (keyPath, name);
    }

    private static (string KeyPath, string? Name) Row(string file, string text, int line)
    {
        using var f = new ScanFixture();
        f.Write(file, text);
        return At(f, file, line);
    }

    private static void Expect(string file, string text, int line, string keyPath, string? name, string caseName)
    {
        var (actualPath, actualName) = Row(file, text, line);
        Assert.True(keyPath == actualPath, caseName + ": key path");
        if (name is not null)
            Assert.True(name == actualName, caseName + ": name");
    }

    // ---------------------------------------------------------------- Task 1: ordinary keys (D1), the member classes (D2)

    [Fact]
    public void Grafana_AnOrdinaryValueElsewhere_DoesNotRedactTheKey() =>
        Expect("grafana/values.yaml", "nameOverride: grafana\ngrafana.ini:\n  database:\n    password: zq9-fake-A1\n", 4,
            @"grafana\.ini.database.password", "grafana-values-grafana-ini-database-password", "grafana");

    [Fact]
    public void Compose_ASilencedValue_DoesNotRedactTheKey() =>
        Expect("compose.yaml",
            "services:\n  app:\n    environment:\n      DB_PASS: ${POSTGRES_PASSWORD}\n  db:\n    environment:\n      POSTGRES_PASSWORD: zq9-fake-B2\n", 7,
            "services.db.environment.POSTGRES_PASSWORD", "compose-services-db-environment-postgres_password", "compose");

    [Fact]
    public void Compose_DashAndDotValues_DoNotCollapseThePath() =>
        Expect("compose.yaml",
            "services:\n  app:\n    args: [\"-\"]\n    build: {context: .}\n  db:\n    environment:\n      POSTGRES_PASSWORD: zq9-fake-B3\n", 7,
            "services.db.environment.POSTGRES_PASSWORD", "compose-services-db-environment-postgres_password", "separators");

    [Fact]
    public void ANonOrdinaryKeySpellingAValue_StaysRedacted() =>
        Expect("r.yaml", "note: hunter2\nhunter2:\n  password: zq9\n", 3, "[key].password", null, "hunter2");

    // ---------------------------------------------------------------- Task 2: names from the sibling name: or key: (D3)

    private const string DeployYaml = "spec:\n  template:\n    spec:\n      containers:\n        - env:\n            - name: DATABASE_URL\n"
        + "              value: postgres://app:zq9fakeC3@db:5432/app\n";

    private const string DeployJson = "{\"spec\": {\"template\": {\"spec\": {\"containers\": [{\"env\": [{\n"
        + "\"name\": \"DATABASE_URL\",\n\"value\": \"postgres://app:zq9fakeC3@db:5432/app\"\n}]}]}}}}\n";

    [Theory]
    [InlineData("deploy yaml", "deploy.yaml", DeployYaml, 7, "spec.template.spec.containers[0].env[0].value",
        "deploy-spec-template-spec-containers-0-env-database_url")]
    [InlineData("deploy json", "deploy.json", DeployJson, 3, "spec.template.spec.containers[0].env[0].value",
        "deploy-spec-template-spec-containers-0-env-database_url")]
    [InlineData("extraEnvVars", "app/values.yaml", "extraEnvVars:\n  - name: SMTP_PASSWORD\n    value: zq9-fake-D4\n", 3,
        "extraEnvVars[0].value", "app-values-extraenvvars-smtp_password")]
    [InlineData("settings key", "svc.yaml", "settings:\n  - first\n  - key: api_token\n    value: zq9-fake-E5\n", 4,
        "settings[1].value", "svc-settings-api_token")]
    [InlineData("no index", "svc.yaml", "x:\n  name: OAUTH2_SECRET\n  value: zq9-fake-G7\n", 3, "x.value", "svc-x-oauth2_secret")]
    [InlineData("root mapping", "svc.yaml", "name: API_TOKEN\nvalue: zq9-fake-N3\n", 2, "value", "svc-api_token")]
    [InlineData("root sequence", "svc.yaml", "- name: API_TOKEN\n  value: zq9-fake-N4\n", 2, "[0].value", "svc-api_token")]
    // Safety: the positional name.
    [InlineData("stored pair name (rule 3)", "svc.yaml", "password: OAUTH_TOKEN_X\nenv:\n  - name: OAUTH_TOKEN_X\n    value: zq9-fake-H8\n", 4,
        "env[0].value", "svc-env-0-value")]
    [InlineData("entropy pair name (rule 3)", "svc.yaml", "env:\n  - name: token_aB3dE6gH9jK2mN5pQ8rS\n    value: zq9-fake-J9\n", 3,
        "env[0].value", "svc-env-0-value")]
    [InlineData("pair name with a space (rule 2)", "svc.yaml", "env:\n  - name: \"db pass\"\n    value: postgres://app:zq9fakeK1@db:5432/app\n", 3,
        "env[0].value", "svc-env-0-value")]
    public void PairName_NamesTheValue(string caseName, string file, string text, int line, string keyPath, string name) =>
        Expect(file, text, line, keyPath, name, caseName);

    // ---------------------------------------------------------------- Task 5: setting values never redact a key (B5b item 1)

    /// <summary>
    /// A setting (B5b's <c>ItemAction.Setting</c>, Hits None) is a plain member, never a secret one, so its value
    /// (<c>basic</c>) doesn't redact the ordinary key <c>basicAuth</c> that contains it.
    /// </summary>
    [Fact]
    public void ASettingValue_DoesNotRedactAnOrdinaryKey()
    {
        using var f = new ScanFixture();
        const string file = "app/values.yaml";
        f.Write(file, "auth:\n  token_type: basic\n  token: zq9-fake-P4\nbasicAuth:\n  password: zq9-fake-Q5\n");
        var report = f.Json(file);
        Assert.True(ScanFixture.Items(report).All(i => i.GetProperty("line").GetInt32() != 2), "token_type is no item (not converted)");
        Assert.True(report.GetProperty("possiblySettings").EnumerateArray().Any(e => e.GetProperty("keyPath").GetString() == "auth.token_type"),
            "token_type is suggested as a setting");
        var (keyPath, name) = At(f, file, 5);
        Assert.True(keyPath == "basicAuth.password", "setting: key path");
        Assert.True(name == "app-values-basicauth-password", "setting: name");
    }
}
