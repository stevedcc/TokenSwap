using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Final review GLM I5: each <see cref="Undecided"/> entry found by the reviewers, as a hand-built run that shows it today
/// and that its predicate recognises (so the entry's shrunk run is a fact, not a record of an old generator).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class UndecidedExamplesTests(ITestOutputHelper output)
{
    private int _id;

    private GenEntry E(string key, string text, GenStyle style = GenStyle.Plain, string kind = "") =>
        new() { KeyId = ++_id, Key = key, Value = new GenScalar { Id = ++_id, Text = text, Style = style, Kind = kind } };

    private GenEntry M(string key, params GenEntry[] entries) =>
        new() { KeyId = ++_id, Key = key, Value = new GenMap { Entries = [.. entries] } };

    private static GenFile F(string name, params GenDoc[] docs) =>
        new()
        {
            Name = name, Docs = [.. docs],
            Format = name.EndsWith(".jsonc", StringComparison.Ordinal) ? GenFormat.Jsonc : name.EndsWith(".json", StringComparison.Ordinal) ? GenFormat.Json : GenFormat.Yaml,
        };

    private static GenDoc D(params GenEntry[] entries) => new() { Root = new GenMap { Entries = [.. entries] } };

    private static List<Metamorphic.Difference> Compare(Rewrite rewrite, GenRun before, GenRun after)
    {
        using var ws = new HarnessWorkspace();
        using var vb = new SimVault(before.Vault);
        using var va = new SimVault(after.Vault);
        var mb = ws.Write(before);
        var ob = HarnessRunner.Scan(TodayPipeline.Instance, ws, mb, vb, new HarnessRunner.ScanOptions(Real: false, Explain: false));
        var ma = ws.Write(after);
        var oa = HarnessRunner.Scan(TodayPipeline.Instance, ws, ma, va, new HarnessRunner.ScanOptions(Real: false, Explain: false));
        return Metamorphic.Compare(rewrite, before, mb, ob, after, ma, oa);
    }

    /// <summary>The two scanned sides of a rewrite, as a rewrite quirk reads them.</summary>
    private static Metamorphic.Sides Sides(GenRun before, GenRun after)
    {
        using var ws = new HarnessWorkspace();
        using var vb = new SimVault(before.Vault);
        using var va = new SimVault(after.Vault);
        var mb = ws.Write(before);
        var ob = HarnessRunner.Scan(TodayPipeline.Instance, ws, mb, vb, new HarnessRunner.ScanOptions(Real: false, Explain: false));
        var ma = ws.Write(after);
        var oa = HarnessRunner.Scan(TodayPipeline.Instance, ws, ma, va, new HarnessRunner.ScanOptions(Real: false, Explain: false));
        return Metamorphic.SidesOf(before, mb, ob, after, ma, oa);
    }

    private static RewriteQuirk Quirk(string rewrite, string name) =>
        Assert.Single(Undecided.RewriteQuirks, q => q.Rewrite == rewrite && q.Name.StartsWith(name, StringComparison.Ordinal));

    /// <summary>
    /// Review R2-M1: the reordering quirk needs one twin secret-like and the other not. With no Kubernetes twin, "11" is
    /// stored twice by K-only scalars: an elsewhere-only difference at "was 11 before" in that run is not the quirk.
    /// </summary>
    [Fact]
    public void AnElsewhereDifference_WithNoSecretLikeTwin_IsNotTheReorderingQuirk()
    {
        var f1 = F("f1.json", D(E("annotations", "was 11 before", GenStyle.JsonString)));
        var f2 = F("f2.yml", D(E("secretkeys", "11", GenStyle.Literal), E("totp", "11")));
        var run = new GenRun { Seed = 1, Files = [f2, f1] };
        var id = ((GenScalar)f1.Docs[0].Root.Entries[0].Value).Id;
        var sides = Sides(run, run);
        string[] facts = [.. sides.PBefore.ByModel.GetValueOrDefault(id) ?? []];
        var pair = new Metamorphic.Pair(id, "was 11 before", "value", GenStyle.JsonString, GenStyle.JsonString, facts,
            [.. facts, "item Value LeftInPlace elsewhere cell=Suspicious hits=None row=None"], false);
        output.WriteLine(string.Join("\n", sides.PBefore.ByModel.Select(kv => $"{kv.Key}: {string.Join(" | ", kv.Value)}")));

        Assert.False(Quirk(Metamorphic.Reorder.Name, "an elsewhere listing of a value stored twice").Matches(pair, sides));
    }

    /// <summary>
    /// The location examples (the quoting quirk's printed rule, a --convert by full location) run on Unix only: a full
    /// location's file must start with <c>/</c> (AttachEntry.LocationReason), so a Windows path (<c>D:\...</c>) prints no
    /// attach-setting rule and takes no location choice (CI's windows-latest leg).
    /// </summary>
    [Fact]
    public void AFullLocation_IsPosixOnly_SoTheLocationExamplesRunOnUnixOnly()
    {
        Assert.Null(TswapCore.Extract.AttachEntry.LocationReason("/tmp/tswap-gen-x/f0.yaml#secret-version@1"));
        Assert.NotNull(TswapCore.Extract.AttachEntry.LocationReason(@"D:\a\tswap-gen-x\f0.yaml#secret-version@1"));
        Assert.NotNull(TswapCore.Extract.AttachEntry.LocationReason("D:/a/tswap-gen-x/f0.yaml#secret-version@1"));
    }

    /// <summary>Reordering: whether "was 11 before" is listed elsewhere depends on the files' order (seed 5828384).</summary>
    [Fact]
    public void ReorderingFiles_ChangesAnElsewhereListing_AsTheQuirkSays()
    {
        var f0 = F("f0.yaml", D(E("zqsentinel_password", "Zq9aaaaa-companion"), M("data", E("host", "MTE=", kind: "k8s-data")), E("type", "Opaque"), E("kind", "Secret"), E("apiVersion", "v1")));
        var f1 = F("f1.json", D(E("annotations", "was 11 before", GenStyle.JsonString)));
        var f2 = F("f2.yml", D(E("secretkeys", "11", GenStyle.Literal), E("totp", "11")));

        var differences = Compare(Metamorphic.Reorder, new GenRun { Seed = 1, Files = [f2, f1, f0] }, new GenRun { Seed = 1, Files = [f0, f2, f1] });

        output.WriteLine(string.Join("\n", differences));
        var d = Assert.Single(differences);
        Assert.Equal("was 11 before", d.Pair.Text);
        Assert.StartsWith("quirk: an elsewhere listing of a value stored twice", d.Explained);
    }

    /// <summary>Quoting ON elsewhere in the run changes whether a setting under secret-version prints its rule (seed 69109113).</summary>
    [UnixFact("an attach-setting rule is printed only for a full location, which is POSIX-only")]
    public void QuotingAnotherValue_ChangesASettingsRule_AsTheQuirkSays()
    {
        GenRun Run(GenStyle on)
        {
            _id = 0;
            return new GenRun
            {
                Seed = 2,
                Files = [F("f0.yaml", D(E("zqsentinel_password", "Zq9bbbbb-companion"), E("secret-version", "bearer", GenStyle.Single))), F("f2.yaml", D(E("pin-code", "ON", on)))],
            };
        }

        var differences = Compare(Metamorphic.Quoting, Run(GenStyle.Double), Run(GenStyle.Plain));

        output.WriteLine(string.Join("\n", differences));
        Assert.Equal(2, differences.Count);
        Assert.Contains(differences, d => d.Pair.Text == "ON" && d.Explained!.StartsWith("the plain-only null and boolean value exclusion", StringComparison.Ordinal));
        Assert.Contains(differences, d => d.Pair.Text == "bearer" && d.Explained!.StartsWith("quirk: a short redaction member inside a setting's key path", StringComparison.Ordinal));
    }

    /// <summary>
    /// Review R2-M1: the quoting quirk needs the short member's own quoting to change. The same pair (the setting's rule
    /// withheld on one side) over two runs where ON is quoted alike is not the quirk.
    /// </summary>
    [UnixFact("an attach-setting rule is printed only for a full location, which is POSIX-only")]
    public void ARuleNoteDifference_WithTheMembersQuotingUnchanged_IsNotTheQuotingQuirk()
    {
        GenRun Run(GenStyle on)
        {
            _id = 0;
            return new GenRun
            {
                Seed = 2,
                Files = [F("f0.yaml", D(E("zqsentinel_password", "Zq9bbbbb-companion"), E("secret-version", "bearer", GenStyle.Single))), F("f2.yaml", D(E("pin-code", "ON", on)))],
            };
        }
        var pair = Assert.Single(Compare(Metamorphic.Quoting, Run(GenStyle.Double), Run(GenStyle.Plain)), d => d.Pair.Text == "bearer").Pair;
        var quirk = Quirk(Metamorphic.Quoting.Name, "a short redaction member inside a setting's key path");
        Assert.True(quirk.Matches(pair, Sides(Run(GenStyle.Double), Run(GenStyle.Plain))));

        Assert.False(quirk.Matches(pair, Sides(Run(GenStyle.Double), Run(GenStyle.Double))));
        Assert.False(quirk.Matches(pair, Sides(Run(GenStyle.Plain), Run(GenStyle.Plain))));
    }

    /// <summary>
    /// 100k review (seed 143832797): quoting 'n' makes it a secret (the plain-only boolean exclusion decides that); the
    /// setting thanos.yaml holds it as a substring, so it is never suggested: "(no rule can be printed for this location)"
    /// where it had no target before. Not the target knock-on (no rule is printed on either side).
    /// Round 4 (MiMo M1): it runs on every platform: both notes are decided before any location is printed
    /// (SettingShapes.cs:237-238), and it passes with full locations refused as on Windows.
    /// </summary>
    [Fact]
    public void QuotingAShortValue_HeldInASettingsValue_WithholdsItsRule_AsTheQuirkSays()
    {
        GenRun Run(GenStyle setting, GenStyle member)
        {
            _id = 0;
            return new GenRun { Seed = 10, Files = [F("f0.yml", D(E("auth-issuer", "thanos.yaml", setting, "file-name")), D(E("auth", "n", member, "bool")))] };
        }

        var differences = Compare(Metamorphic.Quoting, Run(GenStyle.Plain, GenStyle.Plain), Run(GenStyle.Double, GenStyle.Single));

        output.WriteLine(string.Join("\n", differences));
        Assert.All(differences, d => Assert.NotNull(d.Explained));
        Assert.StartsWith("quirk: a short secret value inside a setting's value", Assert.Single(differences, d => d.Pair.Text == "thanos.yaml").Explained);
    }

    /// <summary>
    /// 100k review: the never-suggested quirk needs the short member's own quoting to change and the setting's value to
    /// hold it: the same pair over runs where 'n' is quoted alike, or for a value without it, is not the quirk.
    /// </summary>
    [Fact]
    public void ANeverSuggestedDifference_WithoutTheMembersQuotingOrInAnotherValue_IsNotTheQuirk()
    {
        GenRun Run(GenStyle setting, GenStyle member)
        {
            _id = 0;
            return new GenRun { Seed = 10, Files = [F("f0.yml", D(E("auth-issuer", "thanos.yaml", setting, "file-name")), D(E("auth", "n", member, "bool")))] };
        }
        var pair = Assert.Single(Compare(Metamorphic.Quoting, Run(GenStyle.Plain, GenStyle.Plain), Run(GenStyle.Double, GenStyle.Single)), d => d.Pair.Text == "thanos.yaml").Pair;
        var quirk = Quirk(Metamorphic.Quoting.Name, "a short secret value inside a setting's value");
        Assert.True(quirk.Matches(pair, Sides(Run(GenStyle.Plain, GenStyle.Plain), Run(GenStyle.Double, GenStyle.Single))));

        Assert.False(quirk.Matches(pair, Sides(Run(GenStyle.Plain, GenStyle.Single), Run(GenStyle.Double, GenStyle.Single))));
        Assert.False(quirk.Matches(pair with { Text = "server.pem" }, Sides(Run(GenStyle.Plain, GenStyle.Plain), Run(GenStyle.Double, GenStyle.Single))));
    }

    /// <summary>
    /// Round 4 (GLM R4-M2): the mechanism is the short member becoming stored on one side only (its stored value is what
    /// NeverSuggest finds in the setting's value). 'n' quoted on both sides ("n" then 'n') changes its style but is stored
    /// on both: the same pair over those runs is not the quirk.
    /// </summary>
    [Fact]
    public void ANeverSuggestedDifference_WithTheMemberStoredOnBothSides_IsNotTheQuirk()
    {
        GenRun Run(GenStyle setting, GenStyle member)
        {
            _id = 0;
            return new GenRun { Seed = 10, Files = [F("f0.yml", D(E("auth-issuer", "thanos.yaml", setting, "file-name")), D(E("auth", "n", member, "bool")))] };
        }
        var pair = Assert.Single(Compare(Metamorphic.Quoting, Run(GenStyle.Plain, GenStyle.Plain), Run(GenStyle.Double, GenStyle.Single)), d => d.Pair.Text == "thanos.yaml").Pair;
        var quirk = Quirk(Metamorphic.Quoting.Name, "a short secret value inside a setting's value");

        Assert.False(quirk.Matches(pair, Sides(Run(GenStyle.Plain, GenStyle.Double), Run(GenStyle.Double, GenStyle.Single))));
    }

    /// <summary>Property 2: a value stored only as a suspicious key; its copy elsewhere has no item (seed 4276260).</summary>
    [Fact]
    public void AValueStoredOnlyAsASuspiciousKey_HasItsCopyUnlisted_AsTheQuirkSays()
    {
        var run = new GenRun
        {
            Seed = 3,
            Files = [F("f0.json", D(E("hook", "was Zq9FtQdVvvZKsBz1hemE6DnxbE before", GenStyle.JsonString), E("Zq9FtQdVvvZKsBz1hemE6DnxbE", "Zq9FtQdVvvZKsBz1hemE6DnxbE", GenStyle.JsonString)))],
        };
        using var ws = new HarnessWorkspace();
        using var vault = new SimVault([]);
        var r = PropertyRun.Make(ws, run, vault);

        var violations = PropertyTests.Violations(ws, r, null);

        output.WriteLine(string.Join("\n", violations));
        var v = Assert.Single(violations, v => v.Property == 2);
        Assert.Equal("silent-copy", v.Code);
        Assert.Equal(KnownTags.Quirk, PropertyTests.Known(v, r)?.Tag);
        Assert.StartsWith("a value stored only as a suspicious key", PropertyTests.Known(v, r)!.Name);
    }

    /// <summary>
    /// Review R2-M1: the suspicious-key quirk needs the key item to be suspicious. A key with a V hit is a stored key item
    /// left in place (not suspicious): a silent copy of its text in that run is not the quirk.
    /// </summary>
    [Fact]
    public void AValueStoredAsAKeyLeftInPlace_IsNotTheSuspiciousKeyQuirk()
    {
        const string Key = "ghp_Zq9abcdeQwErTyUiOpAsDfGhJkLzXcVbNm12";
        var run = new GenRun { Seed = 3, Files = [F("f0.json", D(E("hook", $"was {Key} before", GenStyle.JsonString), E(Key, "plain", GenStyle.JsonString)))] };
        using var ws = new HarnessWorkspace();
        using var vault = new SimVault([]);
        var r = PropertyRun.Make(ws, run, vault);
        var key = Assert.Single(r.Dry.Result!.Items, i => i.Source is TswapCore.Extract.ItemSource.Key);
        Assert.True(key.Stored);
        Assert.Equal(TswapCore.Extract.ItemAction.LeftInPlace, key.Action);

        var silent = new Violation(2, "silent-copy", "f0.json 2:11 (value)", "a copy is neither converted nor listed") { Value = Key };

        Assert.Null(PropertyTests.Known(silent, r));
    }

    /// <summary>
    /// Review R2-M1: the stored-twice quirk needs one twin secret-like and the other not. A value stored twice, by a K-only
    /// block and a K-only scalar (neither secret-like): a silent copy of it in that run is not the quirk.
    /// </summary>
    [Fact]
    public void AValueStoredTwice_NeitherSecretLike_IsNotTheStoredTwiceQuirk()
    {
        const string Value = "Zq9svmwg-hunter!";
        var run = new GenRun
        {
            Seed = 5,
            Files = [F("f0.yaml", D(E("tokenexpiration", $"was {Value} before", GenStyle.Double), E(TswapCore.Extract.KeyWords.BuiltInWords[^1], Value, GenStyle.Literal), E("password", Value)))],
        };
        using var ws = new HarnessWorkspace();
        using var vault = new SimVault([]);
        var r = PropertyRun.Make(ws, run, vault);
        var twins = r.Dry.Result!.Items.Where(i => i.Stored && i.StoredValue?.TrimEnd('\n') == Value).ToList();
        output.WriteLine(string.Join("\n", twins.Select(i => $"{i.Action} hits={i.Judgement.Hits} [{i.StoredValue}]")));
        Assert.Equal(2, twins.Count);
        Assert.All(twins, i => Assert.Equal(TswapCore.Extract.RuleHits.None, i.Judgement.Hits & Properties.SecretLikeHits));

        var silent = new Violation(2, "silent-copy", "f0.yaml 1:18 (value)", "a copy is neither converted nor listed") { Value = Value };

        Assert.Null(PropertyTests.Known(silent, r));
    }

    /// <summary>
    /// 100k review (seeds 247516264, 327537759): a short secret-like value (a Kubernetes Secret's "tls") inside a longer
    /// stored value that isn't secret-like ("tls.key", K only): the matcher takes the longer value's span, so the copy
    /// inside "was tls.key before" is not listed.
    /// </summary>
    [Fact]
    public void AShortSecretInsideALongerStoredValue_HasItsCopyUnlisted_AsTheQuirkSays()
    {
        var all = Check(new GenRun
        {
            Seed = 9,
            Files =
            [
                F("f1.yaml", D(M("stringData", E("api-token", "tls", GenStyle.Double)), E("kind", "Secret", kind: "structure"))),
                F("f0.json", D(E("pincode", "was tls.key before", GenStyle.JsonString), E("secret", "tls.key", GenStyle.JsonString))),
            ],
        });

        var (v, known) = Assert.Single(all, x => x.V.Property == 2);
        Assert.Equal("tls", v.Value);
        Assert.StartsWith("a short secret-like value inside a longer stored value", known?.Name);
    }

    /// <summary>
    /// 100k review: the overlap quirk needs the copy to sit inside the longer stored value. The same run's "tls" copied
    /// as a token of its own ("was tls key before") is not the quirk.
    /// </summary>
    [Fact]
    public void AShortSecretsCopy_OutsideTheLongerValue_IsNotTheOverlapQuirk()
    {
        var run = new GenRun
        {
            Seed = 9,
            Files =
            [
                F("f1.yaml", D(M("stringData", E("api-token", "tls", GenStyle.Double)), E("kind", "Secret", kind: "structure"))),
                F("f0.json", D(E("pincode", "was tls.key before", GenStyle.JsonString), E("secret", "tls.key", GenStyle.JsonString))),
            ],
        };
        using var ws = new HarnessWorkspace();
        using var vault = new SimVault([]);
        var r = PropertyRun.Make(ws, run, vault);

        foreach (var holder in new[] { "was tls key before", "tls.key and tls", "tls" })
            Assert.Null(PropertyTests.Known(new Violation(2, "silent-copy", "f0.json 2:14 (value)", "a copy is not listed") { Value = "tls", Holder = holder }, r));
    }

    /// <summary>The property's violations of <paramref name="run"/> (property 4 with <paramref name="entry"/>), each with its known case.</summary>
    private List<(Violation V, KnownCase? Known)> Check(GenRun run, GenVaultEntry? entry = null)
    {
        using var ws = new HarnessWorkspace();
        using var vault = new SimVault(run.Vault);
        var r = PropertyRun.Make(ws, run, vault);
        var all = PropertyTests.Violations(ws, r, entry).Select(v => (v, PropertyTests.Known(v, r))).ToList();
        output.WriteLine(string.Join("\n", all.Select(x => $"{x.v} => {x.Item2}")));
        return all;
    }

    /// <summary>Property 2: a value stored twice, by a K-only block and a secret-like scalar; its copy has no item (10k: seed 68451836).</summary>
    [Fact]
    public void AValueStoredTwice_SecretLikeAndNot_HasItsCopyUnlisted_AsTheQuirkSays()
    {
        const string Value = "Zq9svmwgYua9ptz1goo2SCohpR";
        var all = Check(new GenRun
        {
            Seed = 5,
            Files = [F("f0.yaml", D(E("tokenexpiration", $"was {Value} before", GenStyle.Double), E(TswapCore.Extract.KeyWords.BuiltInWords[^1], Value, GenStyle.Literal), E("token-seconds", Value)))],
        });

        var (v, known) = Assert.Single(all, x => x.V.Property == 2);
        Assert.Equal("silent-copy", v.Code);
        Assert.StartsWith("a value stored twice, once secret-like and once not", known?.Name);
    }

    /// <summary>Property 4: a suggestion chosen by ID is held back once the vault holds its numeric value (10k: seed 12646643).</summary>
    [Fact]
    public void AnIdChosenSuggestion_IsHeldBackOnceTheVaultHoldsIt_AsTheQuirkSays()
    {
        var run = new GenRun
        {
            Seed = 6,
            Files = [F("f0.jsonc", D(M("zq9vltsrrevive", E("token_port", "5432", GenStyle.JsonNumber))))],
            Convert = new GenConvert { Kind = GenConvertKind.Ids, Picks = [1] },
        };

        var all = Check(run, new GenVaultEntry("added", "5432", GenVaultKind.Current, "Zq9aaaaa-added-other"));

        var (v, known) = Assert.Single(all, x => x.V.Property == 4);
        Assert.Equal("vault-took", v.Code);
        Assert.StartsWith("a suggestion chosen with --convert by ID", known?.Name);
    }

    /// <summary>Property 1: a key judged not secret prints text that is part of a secret value (10k: seed 19393631).</summary>
    [Fact]
    public void AKeyJudgedNotSecret_PrintsPartOfASecretValue_AsTheQuirkSays()
    {
        var all = Check(new GenRun
        {
            Seed = 7,
            Files =
            [
                F("f2.yaml", D(E("application.yml", "db_password=Zq9hyuaf-hunter!\nhost=db.example.com", GenStyle.Literal, "embedded")), D(E("Zq9hyuaf-hunter!", "Zq9svmwg-hunter!", GenStyle.Single))),
                F("f0.jsonc", D(E("connectionString", "Zq9svmwg-hunter!", GenStyle.JsonString))),
            ],
        });

        Assert.Contains(all, x => x.V.Property == 1);
        Assert.All(all.Where(x => x.V.Property == 1), x => Assert.StartsWith("a key judged not secret prints its text as its key path", x.Known?.Name));
    }

    /// <summary>
    /// Review R2-I1: the key-text quirk recognises the value's forms only where that not-secret key's path or the name made
    /// from it is printed. The same run with the whole value, or a redaction form of it, printed on another line (or in
    /// another JSON field) is an unexplained property 1 violation.
    /// </summary>
    [Fact]
    public void AKeyJudgedNotSecret_DoesNotExplain_TheValuePrintedElsewhere()
    {
        const string Value = "Zq9hyuaf-hunter!";
        var run = new GenRun
        {
            Seed = 7,
            Files =
            [
                F("f2.yaml", D(E("application.yml", $"db_password={Value}\nhost=db.example.com", GenStyle.Literal, "embedded")), D(E(Value, "Zq9svmwg-hunter!", GenStyle.Single))),
                F("f0.jsonc", D(E("connectionString", "Zq9svmwg-hunter!", GenStyle.JsonString))),
            ],
        };
        using var ws = new HarnessWorkspace();
        using var vault = new SimVault([]);
        var r = PropertyRun.Make(ws, run, vault);
        // The value the run treats as secret is the embedded block; the key's text is its password, whole.
        var block = Assert.Single(Properties.NeverBurn(r).Select(v => v.Value).Distinct());
        Assert.Contains(Value, block);
        var form = TswapCore.Extract.OutputRedaction.Forms(block!).First(f => f.Length >= 8 && !f.Contains(Sentinel.Mark, StringComparison.OrdinalIgnoreCase));
        var outputs = r.Outputs.Select(o => o.Label switch
        {
            "dry text" => (o.Label, o.Text + $"\n  · line 9  hook: silenced: {Value}"),
            "dry json" => (o.Label, o.Text.Replace("\"keyPath\": \"connectionString\",", $"\"keyPath\": \"connectionString\", \"value\": \"{Value}\",", StringComparison.Ordinal)),
            "real text" => (o.Label, o.Text + $"\n  · line 9  hook: silenced: {form}"),
            _ => o,
        }).ToList();
        Assert.NotEqual(r.Outputs.Single(o => o.Label == "dry json").Text, outputs.Single(o => o.Label == "dry json").Item2);

        var violations = Properties.NeverBurn(r, outputs).ToList();

        output.WriteLine(string.Join("\n", violations.Select(v => $"{v.Output}: {v.Form} => {PropertyTests.Known(v, r)?.Name}")));
        foreach (var label in new[] { "dry text", "dry json", "real text" })
            Assert.Null(PropertyTests.Known(Assert.Single(violations, v => v.Output == label), r));
        // The outputs left as printed are still the quirk.
        Assert.Contains(violations, v => v.Output == "dry text -v");
        Assert.All(violations.Where(v => v.Output is not ("dry text" or "dry json" or "real text")),
            v => Assert.StartsWith("a key judged not secret prints its text as its key path", PropertyTests.Known(v, r)?.Name));
    }

    /// <summary>
    /// Property 5, on the machine: a --convert choice's repeat is listed by the first real run and converted by the second
    /// (10k: seeds 74889983, 78310991).
    /// </summary>
    [UnixFact("--convert by full location is POSIX-only")]
    public void AChoicesListedRepeat_IsConvertedByTheSecondRun_AsTheQuirkSays()
    {
        _id = 0;
        var f0 = F("f0.yml", D(E("kind", "ConfigMap")));
        var chosen = ((GenScalar)f0.Docs[0].Root.Entries[0].Value).Id;
        var run = new GenRun
        {
            Seed = 8,
            Files = [F("f1.yml", D(E("kind", "ConfigMap"))), f0],
            Convert = new GenConvert { Kind = GenConvertKind.Locations, Scalars = [chosen] },
        };
        using var ws = new HarnessWorkspace();
        var counts = new PropertyTests.MachineCounts();

        var violations = PropertyTests.OnTheMachine(ws, run, counts);

        output.WriteLine(string.Join("\n", violations) + "\n" + string.Join("\n", counts.Known));
        Assert.Empty(violations);
        Assert.Contains(counts.Known.Keys, k => k.StartsWith("[quirk] a --convert choice's repeat, listed on the first real run", StringComparison.Ordinal));
    }

    /// <summary>
    /// Review R2-I2: the property 5 quirk recognises only the listed repeat's own file (its lines, now the chosen record's
    /// marker) and the chosen record. In the same run, another changed record, the chosen value's own file, and another line
    /// of the repeat's file are unexplained.
    /// </summary>
    [UnixFact("--convert by full location is POSIX-only")]
    public void AChoicesListedRepeat_DoesNotExplain_AnUnrelatedChange()
    {
        _id = 0;
        var f0 = F("f0.yml", D(E("kind", "ConfigMap")));
        var chosen = ((GenScalar)f0.Docs[0].Root.Entries[0].Value).Id;
        var run = new GenRun
        {
            Seed = 8,
            Files = [F("f1.yml", D(E("kind", "ConfigMap"), E("other", "1"))), f0],
            Convert = new GenConvert { Kind = GenConvertKind.Locations, Scalars = [chosen] },
        };
        using var ws = new HarnessWorkspace();
        using var vault = new SimVault([]);
        var r = PropertyRun.Make(ws, run, vault);
        var name = Assert.Single(r.Real.Result!.Items, i => i.ChosenByConvert).SecretName!;
        Assert.Contains(r.Real.Result.Items, i => i.Reason is TswapCore.Extract.ItemReasons.Elsewhere && i.File.Entry.FullPath.EndsWith("f1.yml", StringComparison.Ordinal));
        Violation Changed(string where, string? record = null, string? before = null, string? after = null) =>
            new(5, "changed", where, "the second real run changed its bytes") { Value = record, Before = before, After = after };
        const string F1 = "kind: ConfigMap\nother: 1\n";

        var repeat = Changed("f1.yml", before: F1, after: $"kind: \"\"  # tswap: {name}\nother: 1\n");
        var record = Changed("record", record: name);
        var otherRecord = Changed("record", record: name + "-x");
        var unnamedRecord = Changed("record");
        var chosenFile = Changed("f0.yml", before: "kind: ConfigMap\n", after: $"kind: \"\"  # tswap: {name}\n");
        var otherLine = Changed("f1.yml", before: F1, after: $"kind: \"\"  # tswap: {name}\nother: 2\n");
        var otherMarker = Changed("f1.yml", before: F1, after: $"kind: \"\"  # tswap: {name}-x\nother: 1\n");
        var longerMarker = Changed("f1.yml", before: F1, after: $"kind: \"\"  # tswap: {name}2\nother: 1\n");

        Assert.NotNull(PropertyTests.Known(repeat, r));
        Assert.NotNull(PropertyTests.Known(record, r));
        foreach (var v in new[] { otherRecord, unnamedRecord, chosenFile, otherLine, otherMarker, longerMarker })
            Assert.Null(PropertyTests.Known(v, r));
    }

    /// <summary>The run on the machine: its unexplained violations, and the known cases it met.</summary>
    private (List<Violation> Violations, PropertyTests.MachineCounts Counts) Machine(GenRun run)
    {
        using var ws = new HarnessWorkspace();
        var counts = new PropertyTests.MachineCounts();
        var violations = PropertyTests.OnTheMachine(ws, run, counts);
        output.WriteLine(string.Join("\n", violations.Select(v => $"{v} value={v.Value}\n  before: {v.Before}\n  after: {v.After}")) + "\n" + string.Join("\n", counts.Known));
        return (violations, counts);
    }

    private static GenRun ChosenKind()
    {
        var kind = new GenScalar { Id = 4, Text = "Secret", Style = GenStyle.Plain, Kind = "structure" };
        return new GenRun
        {
            Seed = 11,
            Files = [new GenFile { Name = "f0.yml", Format = GenFormat.Yaml, Docs = [new GenDoc { Root = new GenMap { Entries =
                [new GenEntry { KeyId = 1, Key = "data", Value = new GenMap { Entries = [new GenEntry { KeyId = 2, Key = "token", Value = new GenScalar { Id = 3, Text = "MTI=", Style = GenStyle.Plain, Kind = "k8s-data" } }] } },
                 new GenEntry { KeyId = 5, Key = "kind", Value = kind }] } }] }],
            Convert = new GenConvert { Kind = GenConvertKind.Locations, Scalars = [kind.Id] },
        };
    }

    /// <summary>
    /// 100k review (seeds 81922055, 308848919, 407297927, 648669047): --convert of a Kubernetes Secret's kind: Secret
    /// converts the kind, so the second run no longer reads a Secret and converts its data value as a new record (name-2).
    /// </summary>
    [UnixFact("--convert by full location is POSIX-only")]
    public void AChosenKubernetesKind_HasItsDataConvertedByTheSecondRun_AsTheQuirkSays()
    {
        var (violations, counts) = Machine(ChosenKind());

        Assert.Empty(violations);
        Assert.Equal(2, counts.Known.Where(k => k.Key.StartsWith("[quirk] a Kubernetes Secret's kind chosen with --convert", StringComparison.Ordinal)).Sum(k => k.Value));
    }

    /// <summary>
    /// 100k rerun (seed 81922055 with a vault entry): the vault holds the data value's decoded text as a previous value, so
    /// the first run reuses that record's name; the second converts the data value under the name its key path makes.
    /// </summary>
    [UnixFact("--convert by full location is POSIX-only")]
    public void AChosenKubernetesKind_WithItsDataInTheVault_IsTheSameQuirk()
    {
        var run = ChosenKind();
        run.Vault = [new GenVaultEntry("planted-0", "12", GenVaultKind.Previous, "Zq9zeasd-other")];

        var (violations, counts) = Machine(run);

        Assert.Empty(violations);
        Assert.Equal(2, counts.Known.Where(k => k.Key.StartsWith("[quirk] a Kubernetes Secret's kind chosen with --convert", StringComparison.Ordinal)).Sum(k => k.Value));
    }

    /// <summary>100k review: the chosen-kind quirk is only the data value's own line (now its marker) and its records.</summary>
    [UnixFact("--convert by full location is POSIX-only")]
    public void AChosenKubernetesKind_DoesNotExplain_AnUnrelatedChange()
    {
        using var ws = new HarnessWorkspace();
        using var vault = new SimVault([]);
        var r = PropertyRun.Make(ws, ChosenKind(), vault);
        const string Before = "data:\n  token: MTI=\nkind: \"\"  # tswap: f0-kind:plain\n";
        Violation Changed(string code, string where, string? record = null, string? after = null) =>
            new(5, code, where, "changed") { Value = record, Before = code is "changed" && record is null ? Before : null, After = after };

        Assert.NotNull(PropertyTests.Known(Changed("changed", "f0.yml", after: "data:\n  token: \"\"  # tswap: f0-data-token-2:plain\nkind: \"\"  # tswap: f0-kind:plain\n"), r));
        Assert.NotNull(PropertyTests.Known(Changed("added", "hash", "f0-data-token-2"), r));
        foreach (var v in new[]
        {
            Changed("changed", "f0.yml", after: "data:\n  token: MTI=\nkind: Secret\n"),
            Changed("changed", "f0.yml", after: "data:\n  token: \"\"  # tswap: f0-kind-2:plain\nkind: \"\"  # tswap: f0-kind:plain\n"),
            Changed("changed", "f1.yml", after: "data:\n  token: \"\"  # tswap: f0-data-token-2:plain\nkind: \"\"  # tswap: f0-kind:plain\n"),
            Changed("added", "hash", "f0-kind-2"),
            Changed("added", "hash"),
            Changed("changed", "hash", "f0-kind"),
        })
            Assert.Null(PropertyTests.Known(v, r));
    }

    private GenRun RedactedKeyPath()
    {
        _id = 0;
        return new GenRun
        {
            Seed = 12,
            Files = [F("f1.yml", D(E("password", "Secret")), D(new GenEntry { KeyId = ++_id, Key = "secretkeys", Value = new GenSeq { Items = [new GenScalar { Id = ++_id, Text = "3112", Style = GenStyle.Plain, Kind = "number" }] } }))],
        };
    }

    /// <summary>
    /// 100k review (seed 780187799): a left-in-place value whose key path the first run redacts (secretkeys holds the
    /// converted "Secret") is printed whole by the second, whose run holds no such member: its record gets a second
    /// consumers line.
    /// </summary>
    [Fact]
    public void AKeyPathRedactedOnlyOnTheFirstRun_AddsAConsumersLineOnTheSecond_AsTheQuirkSays()
    {
        var (violations, counts) = Machine(RedactedKeyPath());

        Assert.Empty(violations);
        Assert.Contains(counts.Known.Keys, k => k.StartsWith("[quirk] a left-in-place value whose key path the first run redacts", StringComparison.Ordinal));
    }

    /// <summary>100k review: that quirk is only the redacted item's own record.</summary>
    [Fact]
    public void AKeyPathRedactedOnlyOnTheFirstRun_DoesNotExplain_AnotherRecord()
    {
        using var ws = new HarnessWorkspace();
        using var vault = new SimVault([]);
        var r = PropertyRun.Make(ws, RedactedKeyPath(), vault);
        var left = Assert.Single(r.Real.Result!.Items, i => i.Action is TswapCore.Extract.ItemAction.LeftInPlace).SecretName!;
        var converted = Assert.Single(r.Real.Result.Items, i => i.Action is TswapCore.Extract.ItemAction.Converted).SecretName!;

        Assert.NotNull(PropertyTests.Known(new Violation(5, "changed", "hash", "changed") { Value = left }, r));
        Assert.Null(PropertyTests.Known(new Violation(5, "changed", "hash", "changed") { Value = converted }, r));
        Assert.Null(PropertyTests.Known(new Violation(5, "added", "hash", "added") { Value = left }, r));
        Assert.Null(PropertyTests.Known(new Violation(5, "changed", "f1.yml", "changed") { Before = "a", After = "b" }, r));
    }

    private GenRun RevivedSetting()
    {
        _id = 0;
        return new GenRun
        {
            Seed = 13,
            Files = [F("f2.yml", D(E("auth_host", "thanos.yaml", kind: "file-name"))), F("f0.json", D(M("metadata", E("hook", "thanos.yaml", GenStyle.JsonString, "file-name"))))],
        };
    }

    /// <summary>
    /// 100k review (seed 355032527): a setting revived because a suspicious value holds it is stored; that suspicious copy
    /// stays suspicious (a demoted value feeds no F pass) and the second run, the vault holding it, converts it.
    /// </summary>
    [Fact]
    public void ARevivedSettingsSuspiciousCopy_IsConvertedByTheSecondRun_AsTheQuirkSays()
    {
        var (violations, counts) = Machine(RevivedSetting());

        Assert.Empty(violations);
        Assert.Equal(2, counts.Known.Where(k => k.Key.StartsWith("[quirk] a revived setting's suspicious copy", StringComparison.Ordinal)).Sum(k => k.Value));
    }

    /// <summary>
    /// 100k rerun (seed 355032527 unshrunk): the revived setting is a sequence entry, so it is stored and left in place
    /// (position), not converted; its suspicious copy is the same quirk.
    /// </summary>
    [Fact]
    public void ARevivedSettingLeftInPlace_HasItsSuspiciousCopyConvertedByTheSecondRun_AsTheQuirkSays()
    {
        _id = 0;
        var run = new GenRun
        {
            Seed = 13,
            Files =
            [
                F("f2.yml", D(new GenEntry { KeyId = ++_id, Key = "auth_host", Value = new GenSeq { Items = [new GenScalar { Id = ++_id, Text = "thanos.yaml", Style = GenStyle.Plain, Kind = "file-name" }] } })),
                F("f0.json", D(M("metadata", E("hook", "thanos.yaml", GenStyle.JsonString, "file-name")))),
            ],
        };

        var (violations, counts) = Machine(run);

        Assert.Empty(violations);
        Assert.Equal(2, counts.Known.Where(k => k.Key.StartsWith("[quirk] a revived setting's suspicious copy", StringComparison.Ordinal)).Sum(k => k.Value));
    }

    /// <summary>100k review: that quirk is only the suspicious copy's own line (now the revived record's marker) and that record.</summary>
    [Fact]
    public void ARevivedSettingsSuspiciousCopy_DoesNotExplain_AnUnrelatedChange()
    {
        using var ws = new HarnessWorkspace();
        using var vault = new SimVault([]);
        var r = PropertyRun.Make(ws, RevivedSetting(), vault);
        const string Before = "{\n  \"metadata\": {\n    \"hook\": \"thanos.yaml\"\n  }\n}\n";
        Violation File(string where, string after) => new(5, "changed", where, "changed") { Before = Before, After = after };

        Assert.NotNull(PropertyTests.Known(File("f0.json", Before.Replace("\"thanos.yaml\"", "\"# tswap: f2-auth_host:json\"", StringComparison.Ordinal)), r));
        Assert.NotNull(PropertyTests.Known(new Violation(5, "changed", "hash", "changed") { Value = "f2-auth_host" }, r));
        Assert.Null(PropertyTests.Known(File("f0.json", Before.Replace("\"thanos.yaml\"", "\"# tswap: f2-other:json\"", StringComparison.Ordinal)), r));
        Assert.Null(PropertyTests.Known(File("f2.yml", Before.Replace("\"thanos.yaml\"", "\"# tswap: f2-auth_host:json\"", StringComparison.Ordinal)), r));
        Assert.Null(PropertyTests.Known(File("f0.json", Before.Replace("metadata", "meta", StringComparison.Ordinal)), r));
        Assert.Null(PropertyTests.Known(new Violation(5, "changed", "hash", "changed") { Value = "f2-auth_host-2" }, r));
    }
}
