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
}
