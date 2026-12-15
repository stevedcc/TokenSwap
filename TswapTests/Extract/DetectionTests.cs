using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief T72b (#171), Task 2: D3-D6 (K, V, Kubernetes, entropy, exclusions, comments, keys, outcomes). Values are test
/// data; assertions compare outcomes, never print a value (a failure names the row).
/// </summary>
public class DetectionTests
{
    // ---------------------------------------------------------------- helpers

    internal const string Rest36 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ";
    internal static readonly string Ghp = "ghp_" + Rest36;
    internal static string Chars(int n) => string.Concat(Enumerable.Range(0, n).Select(i => (char)('a' + i % 26)));

    /// <summary>"converted", "suspicious", "silent" or "left:&lt;reason&gt;".</summary>
    internal static string Describe(Judgement j) => j.Action switch
    {
        ItemAction.None => "silent",
        ItemAction.Suspicious => "suspicious",
        ItemAction.LeftInPlace => "left:" + j.Reason,
        _ => "converted",
    };

    internal static ReadResult ReadYaml(string yaml)
    {
        var r = YamlScalarReader.Read(yaml);
        Assert.True(r.Failure is null, $"read failed: {r.Failure}");
        return r;
    }

    internal static ReadResult ReadJson(string json)
    {
        var r = JsonScalarReader.Read(System.Text.Encoding.UTF8.GetBytes(json));
        Assert.True(r.Failure is null, $"read failed: {r.Failure}");
        return r;
    }

    /// <summary>The judgement of the value scalar at <paramref name="path"/> (YamlScalarReaderTests.PathText form), or of the only one.</summary>
    internal static Judgement JudgeYaml(string yaml, string? path = null, DetectionRules? rules = null) =>
        JudgeIn(ReadYaml(yaml), InputFormat.Yaml, yaml, path, rules);

    internal static Judgement JudgeJson(string json, string? path = null, DetectionRules? rules = null) =>
        JudgeIn(ReadJson(json), InputFormat.Json, null, path, rules);

    private static Judgement JudgeIn(ReadResult r, InputFormat format, string? text, string? path, DetectionRules? rules)
    {
        var values = r.Scalars.Where(s => !s.IsKey && (path is null || YamlScalarReaderTests.PathText(s.Path) == path)).ToList();
        Assert.True(values.Count == 1, $"expected one value scalar at the path, found {values.Count}");
        var secrets = Detection.SecretDocuments(r);
        var s = values[0];
        return Detection.Judge(s, new ScalarContext(format, secrets.Contains(s.Document), text), rules ?? DetectionRules.BuiltIn);
    }

    private static string Y(string yaml, string? path = null, DetectionRules? rules = null) => Describe(JudgeYaml(yaml, path, rules));

    private static string J(string json, string? path = null, DetectionRules? rules = null) => Describe(JudgeJson(json, path, rules));

    private static bool V(string value, DetectionRules? rules = null) =>
        ValueShapes.Hits(value, (rules ?? DetectionRules.BuiltIn).ValuePrefixes);

    private static string Quoted(string value) => "'" + value.Replace("'", "''") + "'";

    // ---------------------------------------------------------------- words

    [Theory]
    [InlineData("password", "password")]
    [InlineData("dbPassword", "db password")]
    [InlineData("DB_PASSWORD", "db password")]
    [InlineData("db.password", "db password")]
    [InlineData("APIKey", "api key")]
    [InlineData("accessKeyId", "access key id")]
    [InlineData("password2", "password 2")]
    [InlineData("oauth2Token", "oauth 2 token")]
    [InlineData("sha256", "sha 256")]
    [InlineData("PaßWort", "paß wort")]
    [InlineData("", "")]
    public void Words_SplitAsD3Says(string key, string expected) =>
        Assert.Equal(expected.Split(' ', StringSplitOptions.RemoveEmptyEntries), KeyWords.Words(key));

    // ---------------------------------------------------------------- K

    public static TheoryData<string> KHitKeys()
    {
        var data = new TheoryData<string>();
        foreach (var w in KeyWords.BuiltInWords) data.Add(w);
        foreach (var p in KeyWords.BuiltInPairs) data.Add(p.Replace(' ', '_'));
        foreach (var k in new[] { "api_keys", "client_secrets", "tokens", "auth_host", "Authorization", "otp_code" }) data.Add(k);
        return data;
    }

    [Theory]
    [MemberData(nameof(KHitKeys))]
    public void K_Hits(string key) => Assert.Equal("converted", Y($"{key}: abcdefghijklmnop\n", key));

    [Fact]
    public void K_Hits_LastKey_Index_PairName_RepositoryWord()
    {
        Assert.Equal("converted", Y("x:\n  password: abcdefghijklmnop\n", "x.password"));
        Assert.Equal("left:position", Y("passwords:\n  - a\n  - abcdefghijklmnop\n", "passwords[1]"));
        Assert.Equal("converted", Y("env:\n  - name: DB_PASSWORD\n    value: abcdefghijklmnop\n", "env[0].value"));
        var repo = DetectionRules.BuiltIn.WithKeyWords(["zz"]);
        Assert.Equal("converted", Y("zz: abcdefghijklmnop\n", "zz", repo));
    }

    [Theory]
    [InlineData("monkey")]
    [InlineData("keyboard")]
    [InlineData("spinner")]
    [InlineData("bypass")]
    [InlineData("author")]
    [InlineData("country_code")]
    [InlineData("hostname")]
    [InlineData("username")]
    public void K_NoHit(string key) => Assert.Equal("silent", Y($"{key}: abcdefghijklmnop\n", key));

    [Fact]
    public void K_NoHit_PasswordValue_PairNameApp()
    {
        Assert.Equal("silent", Y("password:\n  value: abcdefghijklmnop\n", "password.value"));
        Assert.Equal("silent", Y("env:\n  - name: app\n    value: abcdefghijklmnop\n", "env[0].value"));
    }

    // ---------------------------------------------------------------- V

    internal const string Jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";

    [Fact]
    public void V_Pem()
    {
        Assert.True(V("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"));
        Assert.True(V("-----BEGIN RSA PRIVATE KEY-----\nabc"));
        Assert.False(V("-----BEGIN PUBLIC KEY-----\nabc"));
    }

    [Fact]
    public void V_Jwt()
    {
        Assert.True(V(Jwt));
        Assert.True(V("Bearer " + Jwt));
        Assert.True(V("x" + Jwt + "."));
    }

    [Fact]
    public void V_EveryPrefix_Plus8_Hits_Plus7_DoesNot()
    {
        foreach (var prefix in ValueShapes.VendorPrefixes.Concat(["sk-", "hf_"]))
        {
            Assert.True(V(prefix + Chars(8)), $"{prefix} plus 8");
            Assert.False(V(prefix + Chars(7)), $"{prefix} plus 7");
        }
    }

    public static TheoryData<string, string> GluedHits() => new()
    {
        { "ghp-dot", Ghp + "." },
        { "revoked", "revoked-" + Ghp },
        { "db-dot", "db." + Ghp },
        { "underscore", "_" + Ghp },
        { "x-glued", "x" + Ghp },
        { "assignment-sk", "KEY=sk-" + Chars(20) },
        { "prefix-sk", "prefix-sk-" + Chars(20) },
        { "url-aiza", "https://x/?k=AIza" + new string('a', 35) },
        { "file-akia", "file-AKIA" + new string('A', 16) + ".json" },
        { "x-akia", "xAKIA" + new string('B', 16) + "Z" },
        { "self-hf", "self_hf_" + Chars(10) },
        { "e-acute-sk", "ésk-" + Chars(20) },
        { "task-live", "task_live_abcdefgh" },
        { "xoxe", "xoxe-" + Chars(20) },
        { "percent", "ghp_%61" + Rest36[1..] },
        { "percent-url", "https://x.example/cb?k=ghp_%61" + Rest36[1..] },
        { "zero-width", "ghp_\u200B" + Rest36 },
        { "percent-prefix", "%67hp_" + Rest36 },
        { "akia", "AKIA" + new string('C', 16) },
        { "asia", "ASIA" + new string('D', 16) },
        { "postgres", "postgres://u:p4ss@h/db" },
        { "redis", "redis://:pw@host" },
        { "url-in-text", "see postgres://u:p@h/db now" },
    };

    [Theory]
    [MemberData(nameof(GluedHits))]
    public void V_Hits(string row, string value) => Assert.True(V(value), row);

    public static TheoryData<string, string> NotHits() => new()
    {
        { "task-runner", "task-runner-abcdefgh" },
        { "disk-cache", "disk-cache-abcdefgh" },
        { "mp3", "heyJude.mp3.bak" },
        { "sk-SK", "sk-SK" },
        { "digit-sk", "1sk-" + Chars(20) },
        { "residual-revokedsk", "revokedsk-" + Chars(20) },
        { "residual-xhf", "xhf_" + Chars(10) },
        { "akia-15", "AKIA" + new string('C', 15) },
        { "akia-lower", "AKIA" + new string('C', 15) + "c" },
        { "user-only", "https://user@host" },
        { "query-colon", "https://h/p?x=a:b@c" },
    };

    [Theory]
    [MemberData(nameof(NotHits))]
    public void V_NoHit(string row, string value) => Assert.False(V(value), row);

    [Fact]
    public void V_PemInJson_AndPgp_UnderNote()
    {
        Assert.Equal("converted", J("{\"note\": \"-----BEGIN RSA PRIVATE KEY-----\\r\\nMIIabc\\r\\n-----END RSA PRIVATE KEY-----\"}"));
        Assert.Equal("left:block", Y("note: |\n  -----BEGIN PGP PRIVATE KEY BLOCK-----\n  abc\n"));
    }

    [Fact]
    public void V_OperatorPrefix_OnlyWhenApplied()
    {
        var applied = DetectionRules.BuiltIn with { ValuePrefixes = ["acme_"] };
        Assert.True(V("acme_" + Chars(8), applied));
        Assert.False(V("acme_" + Chars(8), DetectionRules.BuiltIn));
    }

    // ---------------------------------------------------------------- assignment

    public static TheoryData<string> AssignmentHits() =>
    [
        "--password=\"hunter2\"", "-Ddb.password='hunter2'", "$env:PASSWORD=\"hunter2\"", "Password= hunter2",
        "Server=x;Password=y", "Server=x; pwd=y", "--password=y", "-Ddb.password=x", "db.password=x", "DB_PASSWORD=hunter2",
        "https://h/cb?access_token=abc", "?key=" + Chars(20), "x_amz_signature=abc",
    ];

    [Theory]
    [MemberData(nameof(AssignmentHits))]
    public void Assignment_Hits(string value) => Assert.True(V(value), "assignment row");

    public static TheoryData<string> AssignmentNoHits() =>
    [
        "Server=x;Password=;", "MyPasswordHint=y", "cache_key=" + Chars(30), "monkey=y", "?key=" + Chars(19), "?code=us",
    ];

    [Theory]
    [MemberData(nameof(AssignmentNoHits))]
    public void Assignment_NoHit(string value) => Assert.False(V(value), "assignment row");

    [Fact]
    public void Assignment_RepositoryWords_NeverCount()
    {
        var repo = DetectionRules.BuiltIn.WithKeyWords(["zz"]);
        Assert.Equal("silent", Y("note: zz=v\n", "note", repo));
    }

    // ---------------------------------------------------------------- Kubernetes

    [Fact]
    public void Kubernetes()
    {
        Assert.Equal("left:k8s-data", Y("kind: Secret\ndata: {a: x}\n", "data.a"));
        Assert.Equal("converted", Y("kind: Secret\nstringData:\n  a: x\n", "stringData.a"));
        Assert.Equal("converted", J("{\"kind\": \"Secret\", \"stringData\": {\"a\": \"x\"}}", "stringData.a"));
        Assert.Equal("left:k8s-data", J("{\"kind\": \"Secret\", \"data\": {\"a\": \"eA==\"}}", "data.a"));
        Assert.Equal("silent", Y("kind: ConfigMap\ndata:\n  a: x\n", "data.a"));
        Assert.Equal("silent", Y("kind: Secret\nspec:\n  data:\n    a: x\n", "spec.data.a"));
        var two = ReadYaml("kind: ConfigMap\ndata:\n  a: x\n---\nkind: Secret\ndata:\n  b: y\n");
        Assert.Equal([2], Detection.SecretDocuments(two));
    }

    // ---------------------------------------------------------------- entropy

    [Fact]
    public void Entropy()
    {
        Assert.Equal("suspicious", Y("note: aB3dE6gH9jK2mN5pQ8rS\n"));
        Assert.Equal("silent", Y("note: aaaaaaaaaaaaaaaaaaaaaaaa\n"));
        Assert.Equal("silent", Y("note: correct horse battery staple\n"));
        Assert.Equal("silent", Y("note: https://example.com/path/to/thing2026\n"));
        Assert.Equal("silent", Y("note: aB3dE6gH9jK2mN5pQ8r\n"));
        Assert.Equal("silent", Y("note: abcdefghijklmnopqrstuvwxyz\n"));
        const string hex = "0123456789abcdef0123456789abcdef";
        Assert.Equal("suspicious", Y($"note: {hex}\n"));
        Assert.Equal("silent", Y($"sha256: {hex}\n"));
        Assert.Equal("silent", Y($"contentHash: {hex}\n"));
        Assert.Equal("silent", Y($"integrity: {hex}\n"));
        Assert.Equal("silent", Y("etag: 3f2a9c1e-7b4d-4e8f-9a6b-1c2d3e4f5a6b\n"));
    }

    // ---------------------------------------------------------------- value exclusions

    [Theory]
    [InlineData("password: ''\n")]
    [InlineData("password:\n")]
    [InlineData("password: ~\n")]
    [InlineData("password: null\n")]
    [InlineData("password: yes\n")]
    [InlineData("password: On\n")]
    [InlineData("password: y\n")]
    [InlineData("password: True\n")]
    [InlineData("password: !!bool yes\n")]
    [InlineData("password: ${DB_PW}\n")]
    [InlineData("password: '{{ .Values.pw }}'\n")]
    [InlineData("password: ${{ secrets.X }}\n")]
    [InlineData("password: vault:secret/x#pw\n")]
    [InlineData("password: ref+awsssm://app/db\n")]
    public void ValueExclusions_AreSilent(string yaml) => Assert.Equal("silent", Y(yaml, "password"));

    [Fact]
    public void ValueExclusions_Json_AreSilent()
    {
        Assert.Equal("silent", J("{\"password\": null}"));
        Assert.Equal("silent", J("{\"password\": \"# tswap: db:json\"}"));
    }

    /// <remarks>Brief B5f (#557), item D.3: <c>password: "yes"</c> (a quoted boolean) is silent now (NotSecretValuesTests).</remarks>
    [Theory]
    [InlineData("password: \"${{ 'hunter2' }}\"\n")]
    [InlineData("password: \"${{ secrets.X || 'p4ss' }}\"\n")]
    [InlineData("password: '{{ \"hunter2\" }}'\n")]
    [InlineData("password: prefix-${{ secrets.X }}\n")]
    [InlineData("password: ${PASSWORD:-hunter2}\n")]
    [InlineData("password: $DB_PASSWORD\n")]
    public void NotExclusions_AreDetected(string yaml) => Assert.Equal("converted", Y(yaml, "password"));

    [Fact]
    public void MarkerStrings_AreDetected_WhereNotJsonMarkers()
    {
        // YAML: a double-quoted marker-shaped value sits on its own line text: marker-text, still detected.
        Assert.Equal("left:marker-text", Y("password: \"# tswap: other\"\n"));
        Assert.Equal("converted", J("{\"password\": \"# tswap: db\"}"));
    }

    // ---------------------------------------------------------------- the table

    [Fact]
    public void Table_OneRowPerCell()
    {
        var excludeToken = DetectionRules.BuiltIn with { ExcludeKeys = new HashSet<string> { "token" } };
        const string entropy = "aB3dE6gH9jK2mN5pQ8rS";
        // K
        Assert.Equal("silent", Y("token: ${X}\n"));
        Assert.Equal("silent", Y("token: abcdefghijklmnop\n", rules: excludeToken));
        Assert.Equal("silent", Y("token_name: abcdefghijklmnop\n"));
        Assert.Equal("converted", Y("token: abcdefghijklmnop\n"));
        // V
        Assert.Equal("left:excluded-shape", Y($"note: \"${{{Ghp}}}\"\n"));
        Assert.Equal("left:excluded-shape", Y($"token: {Ghp}\n", rules: excludeToken));
        Assert.Equal("left:excluded-shape", Y($"existingSecret: {Ghp}\n"));
        Assert.Equal("converted", Y($"note: {Ghp}\n"));
        // Kubernetes
        Assert.Equal("silent", Y("kind: Secret\nstringData:\n  a: ${X}\n", "stringData.a"));
        Assert.Equal("left:excluded-shape", Y("kind: Secret\nstringData:\n  token: x\n", "stringData.token", excludeToken));
        Assert.Equal("left:excluded-shape", Y("kind: Secret\nstringData:\n  a_name: x\n", "stringData.a_name"));
        Assert.Equal("converted", Y("kind: Secret\nstringData:\n  a: x\n", "stringData.a"));
        // entropy, fallback-free
        Assert.Equal("silent", Y($"note: ${{{entropy}}}\n"));
        Assert.Equal("suspicious", Y($"token: {entropy}\n", rules: excludeToken));
        Assert.Equal("suspicious", Y($"note_path: {entropy}\n"));
        Assert.Equal("suspicious", Y($"note: {entropy}\n"));
    }

    // ---------------------------------------------------------------- outcomes

    [Fact]
    public void Outcomes_InD6sOrder()
    {
        Assert.Equal("left:not-storable", J("{\"password\": \"\\ud800\"}"));
        Assert.Equal("left:not-storable", Y($"password: {new string('a', 65_537)}\n"));
        Assert.Equal("converted", Y($"password: {new string('a', 65_536)}\n"));
        Assert.Equal("left:marker-text", Y("password: hunter2  # tswap: old\n"));
        Assert.Equal("left:marker-text", Y("password: \"a # tswap: x\"\n"));
        Assert.Equal("left:ambiguous-number", Y("pin: 0123\n"));
        Assert.Equal("left:flow", Y("{password: x}\n"));
        Assert.Equal("left:position", Y("password:\n  - x\n", "password[0]"));
        Assert.Equal("left:position", Y("password: &a x\n"));
        Assert.Equal("left:position", Y("password: !t x\n"));
        Assert.Equal("left:position", Y("password:\n  x\n"));
        Assert.Equal("left:block", Y("password: |\n  x\n"));
        Assert.Equal("left:block", Y("password: >\n  x\n"));
        Assert.Equal("converted", Y("password: x\n"));
        Assert.Equal("converted", Y("password: 'x'\n"));
        Assert.Equal("converted", Y("password: \"x\"\n"));
        Assert.Equal("converted", J("{\"password\": \"x\"}"));
        Assert.Equal("converted", J("{\"password\": 1234}"));
    }

    [Fact]
    public void Outcomes_DocumentRoot_IsPosition()
    {
        // A document root has no key, so no K: an assignment makes it a hit.
        const string yaml = "--- \"password=abcdefgh\"\n";
        var root = ReadYaml(yaml).Scalars.Single();
        Assert.Equal(ScalarPosition.DocumentRoot, root.Position);
        Assert.Equal("left:position", Describe(Detection.Judge(root, new ScalarContext(InputFormat.Yaml, false, yaml), DetectionRules.BuiltIn)));
    }

    [Fact]
    public void Outcomes_Precedence()
    {
        Assert.Equal("left:ambiguous-number", Y("{password: 0123}\n"));
        Assert.Equal("left:marker-text", Y("password: |\n  x # tswap: y\n"));
        Assert.Equal("left:excluded-shape", Y($"{{existingSecret: {Ghp}}}\n"));
    }

    // ---------------------------------------------------------------- comments

    private static bool Comment(string yaml, string? json = null)
    {
        var r = json is null ? ReadYaml(yaml) : ReadJson(json);
        var c = Assert.Single(r.Comments);
        return Detection.JudgeComment(c, DetectionRules.BuiltIn).Suspicious;
    }

    [Fact]
    public void Comments()
    {
        Assert.True(Comment($"# old token: {Ghp}\nk: v\n"));
        Assert.False(Comment("# a note\nk: v\n"));
        Assert.False(Comment("# tswap: db\nk: v\n"));
        Assert.True(Comment($"# tswap: db  {Ghp}\nk: v\n"));
        Assert.True(Comment($"# tswap: {Ghp}\nk: v\n"));
        Assert.True(Comment("", "// AccountKey=abc\n{\"k\": 1}"));
        // PR #521 review (GLM r1 M-1): a token wholly inside one percent-escape run is still a hit.
        Assert.True(Comment("# old %67%68%70%5F%61%62%63%64%65%66%67%68%2Ex\nk: v\n"));
    }

    [Fact]
    public void PercentCopy_MapsAMatchEndingInsideARun_ToTheWholeRun()
    {
        // PR #521 review r2 (MiMo Important 1, GLM M-6): "ab%63%40%41" decodes to "abc@A", the escapes one run; the
        // decoded "abc" ([9,12)) came from the raw "ab%63%40%41" ([9,20)), not "ab".
        const string raw = "http://u:ab%63%40%41h/x";
        var copy = ValueShapes.PercentDecodeOnce(raw);
        Assert.Equal("http://u:abc@Ah/x", copy.Text);
        Assert.Equal((9, 20), copy.Original(9, 12));
        Assert.Equal((11, 20), copy.Original(11, 12)); // wholly inside the run
        Assert.Equal((0, 4), copy.Original(0, 4));     // no run
    }

    // ---------------------------------------------------------------- keys

    private static string KeyOutcome(string text, bool json = false)
    {
        var r = json ? ReadJson(text) : ReadYaml(text);
        var key = r.Scalars.Single(s => s.IsKey);
        return Describe(Detection.JudgeKey(key, DetectionRules.BuiltIn));
    }

    [Fact]
    public void Keys()
    {
        Assert.Equal("left:key", KeyOutcome($"{Ghp}: x\n"));
        Assert.Equal("suspicious", KeyOutcome("aB3dE6gH9jK2mN5pQ8rS: x\n"));
        Assert.Equal("silent", KeyOutcome("password: x\n"));
        var undecodable = ReadJson("{\"\\ud800\": \"x\"}");
        Assert.Equal("silent", Describe(Detection.JudgeKey(undecodable.Scalars.Single(s => s.IsKey), DetectionRules.BuiltIn)));
    }
}
