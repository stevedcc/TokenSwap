using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Brief T72b (#171), Task 6: D7's names (<see cref="ExtractNaming"/>) and the key-path text (<see cref="KeyPathText"/>).</summary>
[Collection(StaticSeamCollection.Name)]
public class ExtractNamingTests
{
    private static KeyPath P(params object[] segments)
    {
        var path = KeyPath.Root;
        foreach (var s in segments)
            path = path.Append(s is int i ? new KeySegment(null, i) : new KeySegment((string)s, null));
        return path;
    }

    private static string Name(string? prefix, string realPath, KeyPath path, int document = 1, OutputRedaction? redaction = null, int collision = 1)
    {
        var r = redaction ?? OutputRedaction.Empty;
        var text = string.Concat(ExtractNaming.Name(ExtractNaming.Part(ExtractNaming.PrefixSource(prefix, realPath)), document,
            r.NameParts(path), collision).Parts.Select(p => p.Text));
        Validation.ValidateName(text);
        return text;
    }

    [Fact]
    public void Names()
    {
        Assert.Equal("app-values-prod-postgresql-auth-password", Name(null, "/r/charts/app/values-prod.yaml", P("postgresql", "auth", "password")));
        Assert.Equal("app-values_prod-pw", Name(null, "/r/App/Values_prod.yml", P("pw")));
        Assert.Equal("db-pw", Name(null, "/r/db.yaml", P("pw")));
        Assert.Equal("api-appsettings-development-connectionstrings-default",
            Name(null, "/r/api/appsettings.Development.json", P("ConnectionStrings", "Default")));
        Assert.Equal("prod-env-pw", Name("Prod Env!", "/r/db.yaml", P("pw")));
        Assert.Equal("db-doc2-pw", Name(null, "/r/db.yaml", P("pw"), document: 2));
        Assert.Equal("db-items-3-token", Name(null, "/r/db.yaml", P("items", 3, "token")));
        Assert.Equal("db-x", Name(null, "/r/db.yaml", P("é")));
        Assert.Equal("db-key", Name(null, "/r/db.yaml", P("hunter2"), redaction: new OutputRedaction(["hunter2"], [])));
    }

    [Fact]
    public void Over64_IsShortened_WithTheHash()
    {
        var key = new string('a', 100);
        var whole = "db-" + key;
        var name = Name(null, "/r/db.yaml", P(key));
        Assert.Equal(64, name.Length);
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(whole)))[..8].ToLowerInvariant();
        Assert.Equal(whole[..55] + "-" + hash, name);
    }

    [Fact]
    public void A64CharacterBase_PlusACollision_IsShortenedAgain()
    {
        var key = new string('b', 61);
        Assert.Equal(64, Name(null, "/r/db.yaml", P(key)).Length);
        var second = Name(null, "/r/db.yaml", P(key), collision: 2);
        Assert.Equal(64, second.Length);
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("db-" + key + "-2")))[..8].ToLowerInvariant();
        Assert.EndsWith("-" + hash, second);
    }

    // ---------------------------------------------------------------- brief B5a, Task 1: ordinary keys (D1), the member classes (D2)

    private static string KP(OutputRedaction r, KeyPath p) => r.KeyPath(p).Text;

    private static string NP(OutputRedaction r, KeyPath p, string? pairName = null) => string.Concat(r.NameParts(p, pairName).Select(x => x.Text));

    public static TheoryData<string, bool> OrdinaryKeyRows() => new()
    {
        { new string('a', 40), true },
        { "grafana.ini", true },
        { "POSTGRES_PASSWORD", true },
        { "basicAuthPassword", true },
        { "api-token", true },
        { "DB.Password", true },
        { "stringData", true },
        { new string('a', 41), false },
        { "hunter\n", false },
        { "hunter2", false },
        { "db123", false },
        { "v3", false },
        { "oauth2", false },
        { "Pj4-YQ", false },
        { "\u00C4\u00D6\u00DC", false },
        { "a b", false },
        { "db..x", false },
        { "-x", false },
        { "", false },
    };

    [Theory]
    [MemberData(nameof(OrdinaryKeyRows))]
    public void IsOrdinaryKey_Table(string text, bool expected) => Assert.Equal(expected, OutputRedaction.IsOrdinaryKey(text));

    /// <summary>Task 1's rows: a redaction, the path, whether the row reads the key path or the name parts, and the expected text.</summary>
    private static readonly Dictionary<string, (OutputRedaction R, KeyPath Path, bool KeyPath, string Expected)> Task1Rows = new()
    {
        // Relaxed (D1, D2): an ordinary key is judged against secret members only.
        ["relaxed, grafana key path"] = (new([], ["grafana"]), P("grafana.ini", "database", "password"), true, @"grafana\.ini.database.password"),
        ["relaxed, grafana name parts"] = (new([], ["grafana"]), P("grafana.ini", "database", "password"), false, "grafana-ini-database-password"),
        ["relaxed, quiet key path"] = (new([], [], quiet: ["${POSTGRES_PASSWORD}"]), P("services", "db", "environment", "POSTGRES_PASSWORD"), true,
            "services.db.environment.POSTGRES_PASSWORD"),
        // Separators (the plain pass, D2).
        ["separators, dash all ordinary"] = (new([], ["-"]), P("services", "db", "environment", "POSTGRES_PASSWORD"), false,
            "services-db-environment-postgres_password"),
        ["separators, dot all ordinary"] = (new([], ["."]), P("services", "db", "environment", "POSTGRES_PASSWORD"), true,
            "services.db.environment.POSTGRES_PASSWORD"),
        ["separators, dash db1"] = (new([], ["-"]), P("services", "db1", "environment", "POSTGRES_PASSWORD"), false,
            "services-db1-environment-postgres_password"),
        ["separators, a1.b2"] = (new([], ["a1.b2"]), P("a1", "b2", "password"), true, "[key]"),
        // The stated residuals (D2, residuals 1 and 3), pinned.
        ["residual 3, key path"] = (new([], ["db.pass"]), P("db", "pass"), true, "db.pass"),
        ["residual 3, name parts"] = (new([], ["db-pass"]), P("db", "pass"), false, "db-pass"),
        ["residual 1, name form"] = (new([], ["db-password"]), P("DB.Password", "password"), false, "db-password-password"),
        // Still redacted (the safety rows).
        ["safety, n hunter2 key path"] = (new([], ["hunter2"]), P("hunter2", "password"), true, "[key].password"),
        ["safety, n hunter2 name parts"] = (new([], ["hunter2"]), P("hunter2", "password"), false, "key-password"),
        ["safety, n zq9fakeTok"] = (new([], ["zq9fakeTok"]), P("zq9fakeTok"), true, "[key]"),
        ["safety, quiet hunter2"] = (new([], [], quiet: ["hunter2"]), P("db", "hunter2"), true, "db.[key]"),
        ["safety, s password"] = (new(["password"], []), P("auth", "password"), true, "auth.[key]"),
        ["safety, s grafana"] = (new(["grafana"], []), P("grafana.ini"), true, "[key]"),
        ["safety, stored grafana"] = (new([], [], t => t.Contains("grafana", StringComparison.OrdinalIgnoreCase)), P("grafana.ini"), true, "[key]"),
        ["safety, s db.password"] = (new(["db.password"], []), P("db", "password"), true, "[key]"),
        ["safety, n db-x"] = (new([], ["db-x"]), P("db-x"), true, "db-x"),
        ["safety, n db-x9"] = (new([], ["db-x9"]), P("db-x9"), true, "[key]"),
    };

    public static TheoryData<string> Task1RowNames() => new(Task1Rows.Keys);

    [Theory]
    [MemberData(nameof(Task1RowNames))]
    public void KeyPathsAndNameParts_OrdinaryKeysAndMemberClasses(string caseName)
    {
        var (r, path, keyPath, expected) = Task1Rows[caseName];
        Assert.True(expected == (keyPath ? KP(r, path) : NP(r, path)), caseName);
    }

    [Theory]
    [InlineData("n", "grafana", true)]
    [InlineData("quiet", "grafana", true)]
    [InlineData("s", "grafana", true)]
    [InlineData("n", "ini", true)]
    [InlineData("quiet", "rafan", true)]
    [InlineData("s", "rafan", true)]
    [InlineData("n", "rafan", false)]
    public void Matches_IsUnchanged(string memberClass, string member, bool expected)
    {
        var r = memberClass switch
        {
            "n" => new OutputRedaction([], [member]),
            "quiet" => new OutputRedaction([], [], quiet: [member]),
            _ => new OutputRedaction([member], []),
        };
        Assert.Equal(expected, r.Matches("grafana.ini"));
    }

    /// <summary>Brief B5a, Task 2, D3 rule 3 on its own: the raw pair name is asked of the (case-sensitive) vault check.</summary>
    [Fact]
    public void PairName_HoldingAStoredValue_GivesThePositionalName()
    {
        var r = new OutputRedaction([], ["MySec999_TOKEN"], t => t.Contains("MySec999", StringComparison.Ordinal));
        Assert.True("env-0-value" == NP(r, P("env", 0, "value"), "MySec999_TOKEN"), "MySec999");
    }

    [Fact]
    public void KeyPathText_EscapesAndReplacements()
    {
        var r = OutputRedaction.Empty;
        string T(KeyPath p, bool key = false) => r.KeyPath(p, key).Text;
        Assert.Equal(@"a\\b\.c\#d\[e\]f\~g\@h", T(P(@"a\b.c#d[e]f~g@h")));
        Assert.Equal("x[2].y", T(P("x", 2, "y")));
        Assert.Equal("[key]", T(KeyPath.Root.Append(new KeySegment(null, null, Undecodable: true))));
        Assert.Equal("[complex]", T(KeyPath.Root.Append(new KeySegment(null, null, Complex: true))));
        Assert.Equal("[alias]", T(KeyPath.Root.Append(new KeySegment(null, null, Alias: true))));
        Assert.Equal(@"\[key\]", T(P("[key]")));
        Assert.Equal("(root)", T(KeyPath.Root));
        Assert.Equal("a.[key]", T(P("a"), key: true));
        Assert.Equal(@"a\.b", KeyPathText.Canonical(P("a.b")));
    }
}
