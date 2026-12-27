using System.Text.Json;
using System.Text.RegularExpressions;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Agent;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5g (#557), item 0: <c>tswap -v extract</c> explains each item (a <c>why:</c> line; <c>--json</c>'s <c>why</c>
/// object) and lists the values a rule hit that ended with no item (<c>silenced:</c>; <c>--json</c>'s <c>silenced</c>).
/// Rules only, never a value: every row runs with <c>-v</c> and checks that no value reaches stdout or stderr.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExplainTests
{
    private static readonly string Ghp = Samples.Ghp;

    /// <summary>One verbose scan, in text and --json, each checked for every value given.</summary>
    private sealed record Scan((int Exit, string Out, string Err) Text, (int Exit, string Out, string Err) Json, JsonElement Report)
    {
        public List<JsonElement> Items => ScanFixture.Items(Report);

        public JsonElement Item(string keyPath) => Items.Single(i => i.GetProperty("keyPath").GetString() == keyPath);

        public List<JsonElement> Silenced => Report.GetProperty("silenced").EnumerateArray().ToList();

        public JsonElement SilencedAt(string keyPath) => Silenced.Single(i => i.GetProperty("keyPath").GetString() == keyPath);
    }

    private static Scan Verbose(ScanFixture f, string row, string[] values, params string[] args)
    {
        f.Machine.Verbose = true;
        var text = f.Run(["--dry-run", .. args]);
        var json = f.Run(["--dry-run", "--json", .. args]);
        ExtractVaultTests.NoValue(text, row + " (text)", values);
        ExtractVaultTests.NoValue(json, row + " (json)", values);
        return new Scan(text, json, JsonDocument.Parse(json.Out).RootElement.Clone());
    }

    private static Scan Yaml(ScanFixture f, string row, string yaml, params string[] values)
    {
        f.Write("a.yaml", yaml);
        return Verbose(f, row, values, "a.yaml");
    }

    /// <summary>
    /// A why object as one comparable line: hits | key words | row | exclusion | equalTo | vault | silencedBy | basis, then
    /// (brief B6b-3, item 2) | cellRow | decidedBy | facts.
    /// </summary>
    private static string Why(JsonElement owner)
    {
        var why = owner.GetProperty("why");
        string? S(string name) => why.TryGetProperty(name, out var p) && p.ValueKind is JsonValueKind.String ? p.GetString() : null;
        string L(string name) => string.Join(",", why.GetProperty(name).EnumerateArray().Select(e => e.GetString()));
        var at = why.TryGetProperty("equalTo", out var e) && e.ValueKind is JsonValueKind.Object
            ? $"{e.GetProperty("path").GetString()}:{e.GetProperty("line").GetInt32()}:{e.GetProperty("column").GetInt32()}" : null;
        var facts = why.TryGetProperty("facts", out var fs) ? string.Join(",", fs.EnumerateArray().Select(x => x.GetString())) : "-";
        return $"{L("hits")}|{L("keyWords")}|{S("row")}|{S("exclusionWord")}|{at}|{S("equalToVault")}|{S("silencedBy")}|{S("basis")}"
            + $"|{S("cellRow")}|{S("decidedBy")}|{facts}";
    }

    private static void HasLine(Scan scan, string line) =>
        Assert.True(scan.Text.Out.Split('\n').Contains(line), $"no line '{line}' in the text report:\n{scan.Text.Out}");

    // ------------------------------------------------------------------ one row per hit type

    [Fact]
    public void K_NamesItsKeyWord()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "K", "apiToken: zq-k-value-77\n", "zq-k-value-77");
        HasLine(scan, "      why: key word \"token\" (K); rows: cell.none.k > override.keep");
        Assert.Equal("k|token|none||||||cell.none.k|override.keep|hits-exactly-k,row-is-none,setting-outcome", Why(scan.Item("apiToken")));
    }

    [Fact]
    public void K_ThroughAPairName_NamesItsKeyWords()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "K pair", "env:\n  - name: DB_PASSWORD\n    value: zq-pair-value-77\n", "zq-pair-value-77");
        HasLine(scan, "      why: key word \"password\" (K); rows: cell.none.k > override.keep");
        Assert.Equal("k|password|none||||||cell.none.k|override.keep|hits-exactly-k,row-is-none,setting-outcome", Why(scan.Item("env[0].value")));
    }

    [Fact]
    public void V_NamesTheRuleOnly_NeverThePrefixOrTheValue()
    {
        using var f = new ScanFixture();
        const string Value = "glpat-zq-prefix-77-aaaa-aaaa";
        var scan = Yaml(f, "V", $"note: {Value}\n", Value, "zq-prefix-77", "glpat-");
        HasLine(scan, "      why: a secret's known shape (V); rows: cell.none.v > override.keep");
        Assert.Equal("v||none||||||cell.none.v|override.keep|row-is-none,setting-outcome", Why(scan.Item("note")));
    }

    /// <summary>An operator value prefix: the matched prefix itself is never printed.</summary>
    [Fact]
    public void V_ThroughAnOperatorPrefix_NeverPrintsThePrefix()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile("{\"value_prefixes\": [\"zqv-\"]}");
        var scan = Yaml(f, "V operator", "note: zqv-abcdefgh12\n", "zqv-abcdefgh12", "zqv-");
        HasLine(scan, "      why: a secret's known shape (V); rows: cell.none.v > override.keep");
        Assert.Equal("v||none||||||cell.none.v|override.keep|row-is-none,setting-outcome", Why(scan.Item("note")));
    }

    [Fact]
    public void Entropy_NamesTheRule()
    {
        using var f = new ScanFixture();
        const string Random = "Zq8vR2mW7kT4pX9nB3sL6yH1";
        var scan = Yaml(f, "entropy", $"note: {Random}\n", Random);
        HasLine(scan, "      why: random-looking value (entropy); rows: cell.none.entropy > override.keep");
        Assert.Equal("entropy||none||||||cell.none.entropy|override.keep|row-is-none", Why(scan.Item("note")));
    }

    [Fact]
    public void Kubernetes_NamesTheRule()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "kubernetes", "kind: Secret\nstringData:\n  db: zq-k8s-value-77\n", "zq-k8s-value-77");
        HasLine(scan, "      why: Kubernetes Secret data; rows: cell.none.kubernetes > override.keep");
        Assert.Equal("kubernetes||none||||||cell.none.kubernetes|override.keep|row-is-none,setting-outcome", Why(scan.Item("stringData.db")));
    }

    [Fact]
    public void C_NamesTheRuleOnly_NeverTheHostOrTheUrl()
    {
        using var f = new ScanFixture();
        const string Url = "https://ntfy.sh/zq-host-77.example";
        var scan = Yaml(f, "C", $"alerts: {Url}\n", Url, "zq-host-77.example", "ntfy.sh");
        HasLine(scan, "      why: capability URL (C); rows: cell.none.capability-url > override.keep");
        Assert.Equal("capability-url||none||||||cell.none.capability-url|override.keep|row-is-none,setting-outcome", Why(scan.Item("alerts")));
    }

    [Fact]
    public void CapabilityWord_NamesTheRule()
    {
        using var f = new ScanFixture();
        const string Url = "https://zq-host-77.example/x";
        var scan = Yaml(f, "C word", $"notify:\n  target: {Url}\n", Url, "zq-host-77.example");
        HasLine(scan, "      why: a URL or host under a capability word (C); rows: cell.none.capability-word > override.keep");
        Assert.Equal("capability-word||none||||||cell.none.capability-word|override.keep|row-is-none,setting-outcome", Why(scan.Item("notify.target")));
    }

    [Fact]
    public void Fallback_NamesTheRule()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "fallback", "topic: zqtopicvalue77\n", "zqtopicvalue77");
        HasLine(scan, "      why: a capability key (fallback); rows: cell.none.fallback > override.keep");
        Assert.Equal("fallback||none||||||cell.none.fallback|override.keep|row-is-none", Why(scan.Item("topic")));
    }

    [Fact]
    public void F_FromThisRun_NamesWhereTheValueIsStored_InAnotherFileToo()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: zq-run-value-77\n");
        f.Write("b.yaml", "other: zq-run-value-77\n");
        var scan = Verbose(f, "F run", ["zq-run-value-77"], "a.yaml", "b.yaml");
        HasLine(scan, "      why: equal to the value stored at a.yaml:1:11; rows: cell.none.f > override.keep");
        Assert.Equal("f||none||a.yaml:1:11||||cell.none.f|override.keep|row-is-none,setting-outcome", Why(scan.Item("other")));
    }

    [Fact]
    public void F_FromTheVault_NamesTheVaultSecret()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("zq-vault-value-77", "ingest", "stored");
        var scan = Yaml(f, "F vault", "other: zq-vault-value-77\n", "zq-vault-value-77");
        HasLine(scan, "      why: equal to a vault value (stored); rows: cell.none.f > override.keep");
        Assert.Equal("f||none|||stored|||cell.none.f|override.keep|row-is-none,setting-outcome", Why(scan.Item("other")));
    }

    /// <summary>A value this run stores and the vault holds: both references.</summary>
    [Fact]
    public void F_FromThisRunAndTheVault_SaysBoth()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("zq-both-value-77", "ingest", "stored");
        var scan = Yaml(f, "F both", "password: zq-both-value-77\nother: zq-both-value-77\n", "zq-both-value-77");
        HasLine(scan, "      why: equal to the value stored at a.yaml:1:11; equal to a vault value (stored); rows: cell.none.f > override.keep");
        Assert.Equal("f||none||a.yaml:1:11|stored|||cell.none.f|override.keep|row-is-none,setting-outcome", Why(scan.Item("other")));
    }

    /// <summary>A vault name the vault matcher redacts (it holds another secret's value): the sentinel never appears.</summary>
    [Fact]
    public void F_FromTheVault_ANameTheMatcherRedacts_NeverPrintsTheSentinel()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("zqsentinel", "ingest", "holder");
        f.Machine.Ok("zq-named-value-77", "ingest", "zqsentinel-key");
        var scan = Yaml(f, "vault name", "other: zq-named-value-77\n", "zq-named-value-77", "zqsentinel");
        var why = Why(scan.Item("other"));
        Assert.StartsWith("f||none|||", why);
        Assert.Contains("[REDACTED: holder]-key", why);
        HasLine(scan, "      why: equal to a vault value ([REDACTED: holder]-key); rows: cell.none.f > override.keep");
    }

    [UnixFact("full locations are POSIX paths")]
    public void Chosen_NamesTheChoice()
    {
        using var f = new ScanFixture();
        const string Random = "Zq8vR2mW7kT4pX9nB3sL6yH1";
        f.Write("a.yaml", $"note: {Random}\n");
        var scan = Verbose(f, "chosen", [Random], "--convert", f.Root + "/a.yaml#note@1", "a.yaml");
        Assert.Equal("converted", scan.Item("note").GetProperty("action").GetString());
        HasLine(scan, "      why: random-looking value (entropy); chosen with --convert; rows: cell.none.chosen > override.chosen");
        Assert.Equal("entropy,chosen||none||||||cell.none.chosen|override.chosen|row-is-none,setting-outcome,chosen", Why(scan.Item("note")));
    }

    /// <summary>#580: a suggestion chosen by its ID says so too, though its hits are only the suggestion's own.</summary>
    [Fact]
    public void ChosenByItsId_NamesTheChoice()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "token_url: https://auth.zqsetting.example\n");
        var id = ConvertTests.Ids(JsonDocument.Parse(f.Run("--dry-run", "--json", "a.yaml").Out).RootElement)["token_url"];
        var scan = Verbose(f, "chosen by ID", ["auth.zqsetting.example"], "--convert", id, "a.yaml");
        Assert.Equal("converted", scan.Item("token_url").GetProperty("action").GetString());
        HasLine(scan, "      why: key word \"token\" (K); chosen with --convert; rows: cell.none.k > override.chosen-suggestion");
    }

    // ------------------------------------------------------------------ the other bases

    [Fact]
    public void ASetting_GetsAWhyLine_NotASilencedLine()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "setting", "token_url: https://auth.zqsetting.example\n", "auth.zqsetting.example");
        HasLine(scan, "      why: key word \"token\" (K); read as a setting (a setting word in the key and a setting's shape); rows: cell.none.k > override.setting");
        var setting = scan.Report.GetProperty("possiblySettings").EnumerateArray().Single();
        Assert.Equal("k|token|none|||||setting|cell.none.k|override.setting|hits-exactly-k,row-is-none,setting-outcome,is-setting", Why(setting));
        Assert.Empty(scan.Silenced);
        Assert.DoesNotContain("silenced:", scan.Text.Out, StringComparison.Ordinal);
    }

    [Fact]
    public void AComment_AnElsewhereRepeat_AndAKeyItem_AreExplained()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "bases", $"token: {Ghp}\n# was {Ghp}\n# db: postgres://u:zqcommentpw@h/db\n{Ghp}: x\n", Ghp, "zqcommentpw");
        HasLine(scan, "      why, line 2: holds a value this run or the vault stores; rows: pass.elsewhere");
        HasLine(scan, "      why: a secret's shape or a capability URL in the comment; rows: judge.comment");
        Assert.Equal("||none|||||elsewhere||pass.elsewhere|-", Why(scan.Items.Single(i => i.GetProperty("line").GetInt32() == 2)));
        Assert.Equal("||none|||||comment||judge.comment|-", Why(scan.Items.Single(i => i.GetProperty("line").GetInt32() == 3)));
        // The key is the stored value and a V shape: both hits (F refers to line 1).
        Assert.Equal("v,f||none||a.yaml:1:8|||||judge.key|-", Why(scan.Items.Single(i => i.GetProperty("line").GetInt32() == 4)));
    }

    // ------------------------------------------------------------------ one row per exclusion row

    [Fact]
    public void ValueExclusion_IsNamed()
    {
        using var f = new ScanFixture();
        var value = "vault:" + Ghp;
        var scan = Yaml(f, "value exclusion", $"note: {value}\n", value, Ghp);
        Assert.Equal("left-in-place", scan.Item("note").GetProperty("action").GetString());
        HasLine(scan, "      why: a secret's known shape (V); excluded: a value exclusion; rows: cell.value-exclusion.v > override.keep");
        Assert.Equal("v||value-exclusion||||||cell.value-exclusion.v|override.keep|", Why(scan.Item("note")));
    }

    [Fact]
    public void OperatorExclusion_NamesItsWord()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile("{\"exclude_keys\": [\"token\"]}");
        var scan = Yaml(f, "operator exclusion", $"token: {Ghp}\n", Ghp);
        HasLine(scan, "      why: key word \"token\" (K); a secret's known shape (V); excluded: operator exclude_keys \"token\"; rows: cell.operator-exclusion.v > override.keep");
        Assert.Equal("k,v|token|operator-exclusion|token|||||cell.operator-exclusion.v|override.keep|", Why(scan.Item("token")));
    }

    [Fact]
    public void BuiltInExclusion_NamesItsWord()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "built-in exclusion", $"secretName: {Ghp}\nexistingSecret: {Ghp}x\n", Ghp);
        HasLine(scan, "      why: key word \"secret\" (K); a secret's known shape (V); excluded: built-in last word \"name\"; rows: cell.built-in-exclusion.v > override.keep");
        Assert.Equal("k,v|secret|built-in-exclusion|name|||||cell.built-in-exclusion.v|override.keep|", Why(scan.Item("secretName")));
        HasLine(scan, "      why: key word \"secret\" (K); a secret's known shape (V); excluded: built-in word \"existing\"; rows: cell.built-in-exclusion.v > override.keep");
        Assert.Equal("k,v|secret|built-in-exclusion|existing|||||cell.built-in-exclusion.v|override.keep|", Why(scan.Item("existingSecret")));
    }

    // ------------------------------------------------------------------ silenced values

    private static readonly Dictionary<string, (string Cell, string Row, string Facts)> SilencerRows = new()
    {
        ["placeholder"] = ("cell.none.k", "override.silence.placeholder", "hits-exactly-k,row-is-none,setting-outcome,placeholder"),
        ["configuration-word"] = ("cell.none.k", "override.silence.configuration-word", "hits-exactly-k,row-is-none,setting-outcome,configuration-word"),
        ["count"] = ("cell.none.k", "override.silence.count", "hits-exactly-k,row-is-none,setting-outcome,count"),
        ["template"] = ("cell.value-exclusion.k", "override.silence.template", "hits-exactly-k,whole-template-action"),
        ["duration"] = ("cell.none.k", "override.silence.duration", "hits-exactly-k,row-is-none,setting-outcome,duration"),
        ["quoted-boolean"] = ("cell.none.k", "override.silence.quoted-boolean", "hits-exactly-k,row-is-none,setting-outcome,quoted-boolean"),
        ["reference"] = ("cell.none.k", "override.reference", "hits-exactly-k,row-is-none,setting-outcome,secret-reference"),
    };

    [Theory]
    [InlineData("password: changeme", "placeholder", "a placeholder", "password")]
    [InlineData("password: disabled", "configuration-word", "a configuration word", "password")]
    [InlineData("maxTokens: 48173", "count", "a count under a quantity word", "tokens")]
    [InlineData("password: \"{{ .Values.zqpw }}\"", "template", "a template action", "password")]
    [InlineData("tokenRefresh: 90 minutes", "duration", "a duration", "token")]
    [InlineData("password: \"true\"", "quoted-boolean", "a quoted boolean", "password")]
    [InlineData("passwordKey: zq-db-pass", "reference", "a reference to a Secret or to a key in one", "password")]
    public void EachKOnlySilencer_IsListed(string line, string silencer, string text, string word)
    {
        using var f = new ScanFixture();
        // The sentinel (an item's value) stands in for values too short to check.
        var key = line[..line.IndexOf(':')];
        var value = line[(line.IndexOf(':') + 2)..].Trim('"');
        // "true" is JSON's own word (the report's dryRun): the sentinel covers it.
        string[] values = value == "true" ? ["zq-sentinel-value-77"] : [value, "zq-sentinel-value-77"];
        var scan = Yaml(f, silencer, $"{line}\nzqsentinel_password: zq-sentinel-value-77\n", values);
        Assert.DoesNotContain(scan.Items, i => i.GetProperty("keyPath").GetString() == key);
        // Brief B6b-3 (#580), item 2: each silencer's rows (a template action is a value exclusion too) and facts.
        var (cell, row, facts) = SilencerRows[silencer];
        HasLine(scan, $"  · line 1  {key}: silenced: key word \"{word}\" (K); a K-only silencer: {text}; rows: {cell} > {row}");
        Assert.Equal($"k|{word}|none||||{silencer}||{cell}|{row}|{facts}", Why(scan.SilencedAt(key)));
    }

    [Fact]
    public void ABuiltInLastWord_SilencesAndIsListed()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "built-in silenced", "tokenName: zq-token-name-77\n", "zq-token-name-77");
        HasLine(scan, "  · line 1  tokenName: silenced: key word \"token\" (K); excluded: built-in last word \"name\"; rows: cell.built-in-exclusion.k > override.keep");
        Assert.Equal("k|token|built-in-exclusion|name|||||cell.built-in-exclusion.k|override.keep|hits-exactly-k", Why(scan.SilencedAt("tokenName")));
    }

    [Fact]
    public void AnOperatorExcludeKey_SilencesAndIsListed()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile("{\"exclude_keys\": [\"zqword\"]}");
        var scan = Yaml(f, "operator silenced", "zqword_token: zq-op-value-77\n", "zq-op-value-77");
        HasLine(scan, "  · line 1  zqword_token: silenced: key word \"token\" (K); excluded: operator exclude_keys \"zqword\"; rows: cell.operator-exclusion.k > override.keep");
        Assert.Equal("k|token|operator-exclusion|zqword|||||cell.operator-exclusion.k|override.keep|hits-exactly-k", Why(scan.SilencedAt("zqword_token")));
    }

    /// <summary>The exclusion's word is key text: one that is a stored value is printed as a key path prints it.</summary>
    [Fact]
    public void AnExclusionWord_ThatIsAStoredValue_IsRedacted()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile("{\"exclude_keys\": [\"zqword\"]}");
        var scan = Yaml(f, "exclusion word redacted", "password: zqword\nzqword_token: zq-op-value-77\n", "zqword", "zq-op-value-77");
        HasLine(scan, "  · line 2  [key]: silenced: key word \"token\" (K); excluded: operator exclude_keys \"[key]\"; rows: cell.operator-exclusion.k > override.keep");
        Assert.Equal("k|token|operator-exclusion|[key]|||||cell.operator-exclusion.k|override.keep|hits-exactly-k", Why(scan.SilencedAt("[key]")));
    }

    // ------------------------------------------------------------------ the key-word redaction

    /// <summary>A key word that is a stored value (passcode) is printed as the key path prints it, never as itself.</summary>
    [Fact]
    public void AKeyWord_ThatIsAStoredValue_IsRedacted()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "key word redacted", "passphrase: passcode\nadminPasscode: zq-xy-value-77\n", "passcode", "zq-xy-value-77");
        HasLine(scan, "      why: key word \"[key]\" (K); rows: cell.none.k > override.keep");
        Assert.Equal("k|[key]|none||||||cell.none.k|override.keep|hits-exactly-k,row-is-none,setting-outcome", Why(scan.Items.Single(i => i.GetProperty("line").GetInt32() == 2)));
        Assert.DoesNotContain("passcode", scan.Text.Out, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("passcode", scan.Json.Out, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>A key word that is only part of a stored value prints as the key path does (intended).</summary>
    [Fact]
    public void AKeyWord_ThatIsPartOfAStoredValue_IsPrinted()
    {
        using var f = new ScanFixture();
        var scan = Yaml(f, "key word part", "password: zqpassword77\nother_pass: zq-pass-value-77\n", "zqpassword77", "zq-pass-value-77");
        HasLine(scan, "      why: key word \"pass\" (K); rows: cell.none.k > override.keep");
    }

    // ------------------------------------------------------------------ without -v, and the output streams

    private const string GuardYaml =
        "token: GHPVALUE\npassword: hunter22value\nnote: Zq8vR2mW7kT4pX9nB3sL6yH1\nhook: https://ntfy.sh/zqtopicabc\n" +
        "token_url: https://a.example\nexisting_pin: q1u\napiToken: changeme\nother: hunter22value\nkind: Secret\nstringData:\n  db: zq-k8s-77\n";

    private const string GuardJson = "{\"api_key\": \"zq-json-value-77\", \"namespace_token\": \"zq-ns-77\"}";

    /// <summary>The text report and --json of <see cref="GuardYaml"/> and <see cref="GuardJson"/> as main printed them before B5g.</summary>
    private const string GuardText = "2\na.yaml:\n  \u2713 line 1  token -> a-token (new): would convert\n  \u2713 line 2  password -> a-password (new): would convert\n  ? line 3  note: may be a secret; would not be stored. If it is one, store it with 'tswap ingest' and replace it by hand.\n  \u2713 line 4  hook -> a-hook (new; a capability URL): would convert\n  \u2713 line 8  other -> a-password (same value as earlier in this run): would convert\n  \u2713 line 11  stringData.db -> a-stringdata-db (new): would convert\nb.json:\n  \u2713 line 1  api_key -> b-api_key (new): would convert\n  \u2713 line 1  namespace_token -> b-namespace_token (new): would convert\n\nPossibly settings (left in the file, not stored as secrets; the rule shown lets the operator keep one as a field on the secret beside it):\n  a.yaml line 5: token_url@1 (url)\n    sudo tswap extract rule add attach-setting '{ROOT}/a.yaml#token_url@1'\n    s-ccab: to store it as a secret, run extract with --convert s-ccab\n\nSummary (dry run): 7 would be converted (6 new, 1 same value as earlier in this run), 0 plaintext secrets would be left in place (0 not stored), 1 suspicious value would not be stored, 0 files not read, 0 other files not read (extract reads YAML and JSON only).\nWarning: these files are in a git work tree. Rewriting them doesn't remove the values from git history: treat them as exposed, rotate them, and mark each one with 'tswap burn <name> <reason>'.\nNothing was changed: these files still hold every value listed.\n";

    private const string GuardJsonReport = "2\n{\n  \"dryRun\": true,\n  \"gitWorkTree\": true,\n  \"operatorRules\": \"none\",\n  \"files\": [\n    {\n      \"path\": \"a.yaml\",\n      \"status\": \"converted\"\n    },\n    {\n      \"path\": \"b.json\",\n      \"status\": \"converted\"\n    }\n  ],\n  \"items\": [\n    {\n      \"path\": \"a.yaml\",\n      \"line\": 1,\n      \"column\": 8,\n      \"keyPath\": \"token\",\n      \"document\": 1,\n      \"duplicate\": 1,\n      \"action\": \"converted\",\n      \"name\": \"a-token\",\n      \"reused\": \"new\"\n    },\n    {\n      \"path\": \"a.yaml\",\n      \"line\": 2,\n      \"column\": 11,\n      \"keyPath\": \"password\",\n      \"document\": 1,\n      \"duplicate\": 1,\n      \"action\": \"converted\",\n      \"name\": \"a-password\",\n      \"reused\": \"new\"\n    },\n    {\n      \"path\": \"a.yaml\",\n      \"line\": 3,\n      \"column\": 7,\n      \"keyPath\": \"note\",\n      \"document\": 1,\n      \"duplicate\": 1,\n      \"action\": \"suspicious\"\n    },\n    {\n      \"path\": \"a.yaml\",\n      \"line\": 4,\n      \"column\": 7,\n      \"keyPath\": \"hook\",\n      \"document\": 1,\n      \"duplicate\": 1,\n      \"action\": \"converted\",\n      \"cause\": \"capability-url\",\n      \"name\": \"a-hook\",\n      \"reused\": \"new\"\n    },\n    {\n      \"path\": \"a.yaml\",\n      \"line\": 8,\n      \"column\": 8,\n      \"keyPath\": \"other\",\n      \"document\": 1,\n      \"duplicate\": 1,\n      \"action\": \"converted\",\n      \"name\": \"a-password\",\n      \"reused\": \"run\"\n    },\n    {\n      \"path\": \"a.yaml\",\n      \"line\": 11,\n      \"column\": 7,\n      \"keyPath\": \"stringData.db\",\n      \"document\": 1,\n      \"duplicate\": 1,\n      \"action\": \"converted\",\n      \"name\": \"a-stringdata-db\",\n      \"reused\": \"new\"\n    },\n    {\n      \"path\": \"b.json\",\n      \"line\": 1,\n      \"column\": 13,\n      \"keyPath\": \"api_key\",\n      \"document\": 1,\n      \"duplicate\": 1,\n      \"action\": \"converted\",\n      \"name\": \"b-api_key\",\n      \"reused\": \"new\"\n    },\n    {\n      \"path\": \"b.json\",\n      \"line\": 1,\n      \"column\": 52,\n      \"keyPath\": \"namespace_token\",\n      \"document\": 1,\n      \"duplicate\": 1,\n      \"action\": \"converted\",\n      \"name\": \"b-namespace_token\",\n      \"reused\": \"new\"\n    }\n  ],\n  \"notes\": [],\n  \"possiblySettings\": [\n    {\n      \"path\": \"a.yaml\",\n      \"line\": 5,\n      \"keyPath\": \"token_url\",\n      \"document\": 1,\n      \"duplicate\": 1,\n      \"name\": \"a-token\",\n      \"shape\": \"url\",\n      \"rule\": \"sudo tswap extract rule add attach-setting \\u0027{ROOT}/a.yaml#token_url@1\\u0027\",\n      \"id\": \"s-ccab\",\n      \"convert\": \"--convert s-ccab\"\n    }\n  ],\n  \"summary\": {\n    \"converted\": 7,\n    \"new\": 6,\n    \"reused\": 1,\n    \"leftInPlace\": 0,\n    \"notStored\": 0,\n    \"suspicious\": 1,\n    \"filesRead\": 2,\n    \"filesNotRead\": 0,\n    \"otherFilesNotRead\": 0\n  }\n}\n";

    // Full locations are POSIX paths: on Windows the suggestion has no rule line, only the never-suggest note (as it
    // had before item 0 there too). The golden text was captured on Linux; this is its Windows form.
    private const string RuleLine = "    sudo tswap extract rule add attach-setting '{ROOT}/a.yaml#token_url@1'\n";
    private static readonly string NoRuleLine = string.Format(ReportTemplates.RuleNoteLine, ReportTemplates.NoRuleNote) + "\n";
    private const string RuleJson = "      \"rule\": \"sudo tswap extract rule add attach-setting \\u0027{ROOT}/a.yaml#token_url@1\\u0027\",\n";
    private const string NoRuleJson = "      \"rule\": null,\n      \"ruleNote\": \"" + ReportTemplates.NoRuleNote + "\",\n";

    private static string Platformed(string golden, string rule, string noRule)
    {
        Assert.True(golden.Contains(rule, StringComparison.Ordinal), "the golden report has no rule line");
        return OperatingSystem.IsWindows() ? golden.Replace(rule, noRule, StringComparison.Ordinal) : golden;
    }

    private static readonly Regex Ids = new("s-[0-9a-f]{4,}", RegexOptions.CultureInvariant);

    private static string Normalised(ScanFixture f, (int Exit, string Out, string Err) run) =>
        Ids.Replace((run.Exit + "\n" + run.Out).Replace(f.Root, "{ROOT}", StringComparison.Ordinal), "s-id");

    /// <summary>Without -v, text and --json are byte for byte as before (suggestion IDs and the temporary folder aside).</summary>
    [Fact]
    public void WithoutVerbose_TheReportsAreAsBefore()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", GuardYaml.Replace("GHPVALUE", Ghp));
        f.Write("b.json", GuardJson);
        var text = f.Run("--dry-run", "a.yaml", "b.json");
        var json = f.Run("--dry-run", "--json", "a.yaml", "b.json");
        Assert.Equal(Ids.Replace(Platformed(GuardText, RuleLine, NoRuleLine), "s-id"), Normalised(f, text));
        Assert.Equal(Ids.Replace(Platformed(GuardJsonReport, RuleJson, NoRuleJson), "s-id"), Normalised(f, json));
        foreach (var run in new[] { text, json })
            ExtractVaultTests.NoValue(run, "guard", Ghp, "hunter22value", "Zq8vR2mW7kT4pX9nB3sL6yH1", "zq-k8s-77", "zq-json-value-77");
    }

    /// <summary>
    /// <c>tswap -v extract --json</c> through the composition root in test mode: the <c>[TEST MODE]</c> line goes to
    /// stderr, and stdout is one JSON document.
    /// </summary>
    [Fact]
    public void VerboseJson_InTestMode_StdoutIsOneJsonDocument()
    {
        if (Environment.IsPrivilegedProcess)
            return; // extract refuses elevation; the refusal has its own rows.
        var config = Directory.CreateTempSubdirectory("tswap-b5g-config-");
        var work = Directory.CreateTempSubdirectory("tswap-b5g-work-");
        var harden = ExtractCommand.Harden;
        try
        {
            ExtractCommand.Harden = _ => { };
            var env = new Dictionary<string, string?>
            {
                ["TSWAP_TEST_KEY"] = Convert.ToHexString(new byte[32]).ToLowerInvariant().Replace("00", "a7"),
                ["TSWAP_CONFIG_DIR"] = config.FullName,
            };
            (int, string, string) Host(params string[] args)
            {
                var console = new FakeConsole("");
                using var _ = new RulesSeams(RulesSeams.Fake(new FakeRulesFileSystem()));
                var exit = CliHost.Run(args, console, name => env.GetValueOrDefault(name), isPrivileged: false, processPath: "/usr/local/bin/tswap");
                return (exit, console.OutText, console.ErrorText);
            }
            var (initExit, _, initErr) = Host("init", "--yubikey", "--no-password", "--no-recovery");
            Assert.True(initExit == 0, initErr);
            var file = Path.Combine(work.FullName, "a.yaml");
            File.WriteAllText(file, "password: zq-host-value-77\nmaxTokens: 48173\n");
            var (exit, stdout, stderr) = Host("-v", "extract", "--dry-run", "--json", file);
            Assert.True(exit == 0, $"exit {exit}");
            using var doc = JsonDocument.Parse(stdout);
            Assert.Equal(JsonValueKind.Object, doc.RootElement.ValueKind);
            Assert.Contains("[TEST MODE]", stderr, StringComparison.Ordinal);
            Assert.Single(doc.RootElement.GetProperty("silenced").EnumerateArray());
            ExtractVaultTests.NoValue((exit, stdout, stderr), "host", "zq-host-value-77", "48173");
        }
        finally
        {
            ExtractCommand.Harden = harden;
            config.Delete(true);
            work.Delete(true);
        }
    }

    // ------------------------------------------------------------------ the final review's fix 2

    /// <summary>--json -v: a would-attach item (dry run) and an attached item (real run) carry the setting item's why.</summary>
    [UnixFact(AttachRunTests.Unix)]
    public void WouldAttachAndAttached_CarryTheSettingsWhy()
    {
        using var f = new ScanFixture();
        AttachRunTests.Plant(f, AttachRunTests.Url);
        f.Write("a.yaml", AttachRunTests.Chart);
        f.Machine.Verbose = true;

        var dry = f.Run("--dry-run", "--json", "a.yaml");
        AttachRunTests.NoValue(dry, "would-attach -v", "q9z-secret-1");
        var wouldAttach = ScanFixture.Items(JsonDocument.Parse(dry.Out).RootElement).Single(i => i.GetProperty("action").GetString() == "would-attach");
        Assert.Equal("k|token|none|||||setting|cell.none.k|override.setting|hits-exactly-k,row-is-none,setting-outcome,is-setting", Why(wouldAttach));

        var real = f.Run("--json", "a.yaml");
        AttachRunTests.NoValue(real, "attached -v", "q9z-secret-1");
        var attached = ScanFixture.Items(JsonDocument.Parse(real.Out).RootElement).Single(i => i.GetProperty("action").GetString() == "attached");
        Assert.Equal("k|token|none|||||setting|cell.none.k|pass.attached|hits-exactly-k,row-is-none,setting-outcome,is-setting", Why(attached));

        // The text report's attached line gets the same why.
        using var g = new ScanFixture();
        AttachRunTests.Plant(g, AttachRunTests.Url);
        g.Write("a.yaml", AttachRunTests.Chart);
        g.Machine.Verbose = true;
        var text = g.Run("a.yaml");
        AttachRunTests.NoValue(text, "attached -v text", "q9z-secret-1");
        Assert.Contains(AttachRunTests.AttachedLine + "      why: key word \"token\" (K); read as a setting (a setting word in the key and a setting's shape); rows: cell.none.k > pass.attached\n",
            text.Out, StringComparison.Ordinal);
    }

    /// <summary>A setting revived by a longer value this run stores names where that value is stored, never the value.</summary>
    [Fact]
    public void ARevivedSetting_SaysWhatRevivedIt_FromThisRun()
    {
        using var f = new ScanFixture();
        const string Stored = "zqrevivevaluelong";
        const string Url = "https://" + Stored + ".example.com/token";
        f.Write("a.yaml", "token_url: " + Url + "\n");
        Assert.Single(JsonDocument.Parse(f.Run("--dry-run", "--json", "a.yaml").Out).RootElement.GetProperty("possiblySettings").EnumerateArray());

        var scan = Yaml(f, "revived run", "password: " + Stored + "\ntoken_url: " + Url + "\n", Stored, Url);
        HasLine(scan, "      why: key word \"token\" (K); revived from a setting: holds the value at a.yaml:1:11; rows: cell.none.k > override.revived");
        var why = scan.Item("token_url").GetProperty("why");
        var by = why.GetProperty("revivedBy");
        Assert.Equal(("a.yaml", 1, 11), (by.GetProperty("path").GetString(), by.GetProperty("line").GetInt32(), by.GetProperty("column").GetInt32()));
        Assert.False(why.TryGetProperty("revivedByVault", out _));
        Assert.False(scan.Item("password").GetProperty("why").TryGetProperty("revivedBy", out _));
    }

    /// <summary>A setting revived by a longer vault value names the vault secret, never the value.</summary>
    [Fact]
    public void ARevivedSetting_SaysWhatRevivedIt_FromTheVault()
    {
        using var f = new ScanFixture();
        const string Stored = "zqrevivevaultlong";
        const string Url = "https://" + Stored + ".example.com/token";
        f.Machine.Ok(Stored, "ingest", "stored");
        var scan = Yaml(f, "revived vault", "token_url: " + Url + "\n", Stored, Url);
        HasLine(scan, "      why: key word \"token\" (K); revived from a setting: holds a vault value (stored); rows: cell.none.k > override.revived");
        var why = scan.Item("token_url").GetProperty("why");
        Assert.Equal("stored", why.GetProperty("revivedByVault").GetString());
        Assert.False(why.TryGetProperty("revivedBy", out _));
    }
}
