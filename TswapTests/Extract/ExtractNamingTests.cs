using SecretLocator;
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
            r.NameParts(path), collision, r).Parts.Select(p => p.Text));
        Assert.True(text.Length <= ExtractNaming.MaxLength, "at most 64 characters");
        Validation.ValidateName(text);
        return text;
    }

    /// <summary>The shortening hash of a whole name, computed here.</summary>
    private static string H(string whole) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(whole)))[..8].ToLowerInvariant();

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

    /// <summary>Brief B5a, D4 rule 3 (Existing tests 2): one key of 100 <c>a</c> keeps its last 52 characters after the hash.</summary>
    [Fact]
    public void Over64_IsShortened_WithTheHash()
    {
        var key = new string('a', 100);
        var whole = "db-" + key;
        var name = Name(null, "/r/db.yaml", P(key));
        Assert.Equal(64, name.Length);
        Assert.Equal("db-" + H(whole) + "-" + new string('a', 52), name);
    }

    /// <summary>Brief B5a, D4's collision example (Existing tests 3): the hash after the prefix, the suffix last.</summary>
    [Fact]
    public void A64CharacterBase_PlusACollision_IsShortenedAgain()
    {
        var key = new string('b', 61);
        Assert.Equal(64, Name(null, "/r/db.yaml", P(key)).Length);
        var second = Name(null, "/r/db.yaml", P(key), collision: 2);
        Assert.Equal(64, second.Length);
        Assert.Equal("db-" + H("db-" + key + "-2") + "-" + new string('b', 50) + "-2", second);
    }

    // ---------------------------------------------------------------- brief B5a, Task 3: shortening keeps the last key (D4)

    [Fact]
    public void Shortening_Rule1_KeepsTheLastWholeParts_WithoutALeadingIndex()
    {
        var path = P("datasources", "datasources.yaml", "datasources", 0, "secureJsonData", "basicAuthPassword");
        var whole = "grafana-values-datasources-datasources-yaml-datasources-0-securejsondata-basicauthpassword";
        Assert.Equal(90, whole.Length);
        var name = Name(null, "/r/grafana/values.yaml", path);
        Assert.Equal("grafana-values-" + H(whole) + "-securejsondata-basicauthpassword", name);
        Assert.Equal(56, name.Length);
    }

    [Fact]
    public void Shortening_Rule2_CutsThePrefix()
    {
        var prefix = new string('p', 60);
        var name = Name(prefix, "/r/db.yaml", P("password"));
        Assert.Equal(new string('p', 46) + "-" + H(prefix + "-password") + "-password", name);
        Assert.Equal(64, name.Length);
    }

    [Fact]
    public void Shortening_Rule2_DropsTheIndexPartsAfterTheLastKey()
    {
        var prefix = new string('p', 60);
        var name = Name(prefix, "/r/db.yaml", P("db", 0), redaction: new OutputRedaction([], ["db"]));
        Assert.Equal(new string('p', 52) + "-" + H(prefix + "-db-0") + "-db", name);
        Assert.Equal(64, name.Length);
    }

    [Fact]
    public void Shortening_OnlyIndexParts_ThePrefixAndTheHash()
    {
        var prefix = new string('p', 63);
        var name = Name(prefix, "/r/db.yaml", P(0));
        Assert.Equal(new string('p', 55) + "-" + H(prefix + "-0"), name);
        Assert.Equal(64, name.Length);
    }

    [Fact]
    public void Shortening_OnlyIndexParts_ShortPrefix()
    {
        var path = P([.. Enumerable.Repeat<object>(0, 32)]);
        var whole = "db" + string.Concat(Enumerable.Repeat("-0", 32));
        Assert.Equal(66, whole.Length);
        var name = Name(null, "/r/db.yaml", path);
        Assert.Equal("db-" + H(whole), name);
        Assert.Equal(11, name.Length);
    }

    /// <summary>Safety: a last key cut by rule 3 is re-checked; a cut that leaves a whole-token N member becomes <c>key</c>.</summary>
    [Fact]
    public void Shortening_Rule3_ReChecksTheCut()
    {
        var key = new string('x', 20) + new string('_', 42) + "secretword";
        Assert.Equal(72, key.Length);
        var r = new OutputRedaction([], ["secretword"]);
        Assert.True(OutputRedaction.NameForm(key) == string.Concat(r.NameParts(P(key)).Select(p => p.Text)), "NameParts keeps the key whole");
        var name = Name(null, "/r/db.yaml", P(key), redaction: r);
        Assert.True("db-" + H("db-" + key) + "-key" == name, "the cut is key");
    }

    [Fact]
    public void Shortening_TwoLongPathsEndingInTheSameKey_GetDifferentNames()
    {
        var first = Name(null, "/r/db.yaml", P(new string('a', 60), "password"));
        var second = Name(null, "/r/db.yaml", P(new string('c', 60), "password"));
        Assert.EndsWith("-password", first);
        Assert.EndsWith("-password", second);
        Assert.NotEqual(first, second);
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

    /// <summary>
    /// Brief B6d (#580), item 1: a short-inner member is plain. Of 4 to 7 characters it matches a non-ordinary component in
    /// its base64 form; under 4 it has no encoded forms; neither matches an ordinary key segment.
    /// </summary>
    [Fact]
    public void ShortInnerMembers_ArePlain()
    {
        // base64 of "hunterx" is aHVudGVyeA==, base64url aHVudGVyeA; of "Q7z" UTd6.
        var four = new OutputRedaction([], [], shortInner: ["hunterx"]);
        Assert.True("[key]" == KP(four, P("x1aHVudGVyeA")), "4 to 7: the base64 form in a non-ordinary component");
        Assert.True("[key]" == KP(four, P("x1hunterx")), "4 to 7: itself in a non-ordinary component");
        Assert.True("hunterxUser.password" == KP(four, P("hunterxUser", "password")), "4 to 7: an ordinary key segment");
        Assert.True("hunterxuser-password" == NP(four, P("hunterxUser", "password")), "4 to 7: an ordinary name part");
        var three = new OutputRedaction([], [], shortInner: ["Q7z"]);
        Assert.True("x1UTd6" == KP(three, P("x1UTd6")), "under 4: no base64 form");
        Assert.True("[key]" == KP(three, P("x1Q7z")), "under 4: itself in a non-ordinary component");
        var letters = new OutputRedaction([], [], shortInner: ["abc"]);
        Assert.True("abcUser.password" == KP(letters, P("abcUser", "password")), "under 4: an ordinary key segment");
        Assert.True("abcuser-password" == NP(letters, P("abcUser", "password")), "under 4: an ordinary name part");
        // Spelled across ordinary segments, it prints (the brief's known consequence 4).
        var across = new OutputRedaction([], [], shortInner: ["db.pass"]);
        Assert.True("db.pass" == KP(across, P("db", "pass")), "across ordinary segments: the key path");
        Assert.True("db-pass" == NP(across, P("db", "pass")), "across ordinary segments: the name parts");
        // A text that is also a secret member is secret (_plain.RemoveAll(_secret)).
        var both = new OutputRedaction(["hunterx"], [], shortInner: ["hunterx"]);
        Assert.True("[key].password" == KP(both, P("hunterxUser", "password")), "also secret: secret wins");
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
