using System.Diagnostics;
using System.Text;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 4: the metamorphic checks. Each run of the corpus gets one rewrite (round robin, the next one whose
/// domain the run is in), seeded by the run; both sides are scanned dry with today's pipeline and paired by the model's ids.
/// A difference is a rewrite's rule's, a knock-on of one, a decided difference (<see cref="Properties.DecidedRewrites"/>), or a
/// failure, printed with the seed and the shrunk run.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class MetamorphicTests(ITestOutputHelper output)
{
    /// <summary>One rewrite of one run: both sides and the differences (null when the run is outside the rewrite's domain).</summary>
    internal static (GenRun Before, GenRun After, List<Metamorphic.Difference> Differences, int Paired)? Check(HarnessWorkspace ws, Rewrite rewrite, GenRun run)
    {
        var before = Metamorphic.Pinned(ws, run);
        if (rewrite == Metamorphic.Quoting)
            before = Metamorphic.QuotingChoices(before);
        if (rewrite.Apply(before, new Random(run.Seed)) is not { } after)
            return null;
        // Both vaults stay open until the comparison: the projection asks the result's redaction, which holds their keys.
        using var vb = new SimVault(before.Vault);
        using var va = new SimVault(after.Vault);
        var (mb, ob) = Scan(ws, before, vb);
        var (ma, oa) = Scan(ws, after, va);
        var differences = Metamorphic.Compare(rewrite, before, mb, ob, after, ma, oa, out var paired);
        return (before, after, differences, paired);
    }

    private static (Materialised, PipelineOutcome) Scan(HarnessWorkspace ws, GenRun run, SimVault vault)
    {
        var m = ws.Write(run);
        return (m, HarnessRunner.Scan(TodayPipeline.Instance, ws, m, vault, new HarnessRunner.ScanOptions(Real: false, Explain: false)));
    }

    /// <summary>The rewrite run <paramref name="k"/> of the corpus gets: the first, from <c>k</c> round robin, whose domain it is in.</summary>
    internal static IEnumerable<Rewrite> Order(int k) => Enumerable.Range(0, Metamorphic.All.Count).Select(i => Metamorphic.All[(k + i) % Metamorphic.All.Count]);

    [Fact]
    public void TheRewrites_KeepEveryScalarsOutcome()
    {
        var watch = Stopwatch.StartNew();
        var applied = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var paired = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var explained = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var failures = new Dictionary<string, (GenRun Run, Metamorphic.Difference First)>();
        // Every unexplained difference, by seed (so one never hides another), and the first of each rewrite to shrink.
        var all = new List<string>();
        var runs = 0;
        using var ws = new HarnessWorkspace();
        foreach (var run in DifferentialTests.Corpus())
        {
            var k = runs++;
            foreach (var rewrite in Order(k))
            {
                if (Check(ws, rewrite, run) is not { } result)
                    continue;
                applied[rewrite.Name] = applied.GetValueOrDefault(rewrite.Name) + 1;
                paired[rewrite.Name] = paired.GetValueOrDefault(rewrite.Name) + result.Paired;
                foreach (var d in result.Differences)
                {
                    if (d.Explained is { } why)
                        explained[rewrite.Name + ": " + Metamorphic.Root(why)] = explained.GetValueOrDefault(rewrite.Name + ": " + Metamorphic.Root(why)) + 1;
                    else
                    {
                        all.Add($"{rewrite.Name}, {run.Label} (seed {run.Seed}): {d.Pair.What} {d.Pair.Id} [{d.Pair.Text}] "
                            + $"({d.Pair.Before?.ToString() ?? "-"} -> {d.Pair.After?.ToString() ?? "-"}): {string.Join("; ", d.Pair.FactsBefore)} | {string.Join("; ", d.Pair.FactsAfter)}");
                        failures.TryAdd(rewrite.Name, (run, d));
                    }
                }
                break;
            }
        }
        output.WriteLine($"metamorphic: {runs} runs in {watch.Elapsed.TotalSeconds:F1} s");
        foreach (var (name, n) in applied)
            output.WriteLine($"  {n} x {name} ({paired[name]} scalars, keys and comments with facts paired)");
        foreach (var (name, n) in explained)
            output.WriteLine($"  {n} differences: {name}");
        // Every rewrite ran on the corpus, and paired what it compares.
        Assert.All(Metamorphic.All, r => Assert.True(paired.GetValueOrDefault(r.Name) > 0, $"{r.Name} never paired anything"));
        var reports = failures.Select(f => Report(ws, Metamorphic.All.Single(r => r.Name == f.Key), f.Value.Run, f.Value.First)).ToList();
        Assert.True(reports.Count == 0, $"{all.Count} differences no decided rule explains, in {failures.Count} rewrites:\n" + string.Join("\n", all.Take(300))
            + "\n\nthe first of each rewrite, shrunk:\n\n" + string.Join("\n\n", reports));
    }

    /// <summary>The first unexplained difference's run, shrunk while the rewrite still shows an unexplained difference.</summary>
    internal static string Report(HarnessWorkspace ws, Rewrite rewrite, GenRun run, Metamorphic.Difference first)
    {
        bool Fails(GenRun candidate) => Check(ws, rewrite, candidate) is { } r && r.Differences.Any(d => d.Explained is null);
        var shrunk = GenShrinker.Shrink(run, Fails);
        var b = new StringBuilder();
        b.Append($"{rewrite.Name} changes an outcome on {run.Label} (seed {run.Seed}): {first}\n");
        b.Append("shrunk:\n").Append(shrunk.Describe());
        if (Check(ws, rewrite, shrunk) is { } r)
        {
            b.Append("--- rewritten ---\n").Append(r.After.Describe());
            b.Append("--- differences on the shrunk run ---\n").Append(string.Join("\n", r.Differences));
        }
        return b.ToString();
    }

    /// <summary>Each rewrite on a small run, as written: its domain and what it does to the text.</summary>
    [Fact]
    public void EachRewrite_WritesWhatItSays()
    {
        var id = 0;
        GenEntry E(string key, string text, GenStyle style, string? comment = null) => new()
        {
            KeyId = ++id, Key = key, Value = new GenScalar { Id = ++id, Text = text, Style = style }, Comment = comment, CommentId = comment is null ? 0 : ++id,
        };
        GenDoc D(params GenEntry[] entries) => new() { Root = new GenMap { Entries = [.. entries] } };
        var run = new GenRun
        {
            Seed = 3, Label = "shapes",
            Files =
            [
                new GenFile { Name = "a.yaml", Format = GenFormat.Yaml, Docs = [D(E("password", "Zq9-one", GenStyle.Plain), E("port", "5432", GenStyle.Plain))] },
                new GenFile { Name = "b.yaml", Format = GenFormat.Yaml, Docs = [D(E("token", "Zq9-two", GenStyle.Single, "a note")), D(E("pin", "0123", GenStyle.Plain))] },
            ],
        };
        string Text(GenRun r) => string.Join("", r.Files.Select(f => "--- " + f.Name + "\n" + GenRender.Render(f).Text));

        var json = Metamorphic.YamlJson.Apply(run, new Random(1))!;
        Assert.Equal("--- a.json\n{\n  \"password\": \"Zq9-one\",\n  \"port\": 5432\n}\n" + Text(run)[Text(run).IndexOf("--- b.yaml", StringComparison.Ordinal)..], Text(json));
        var back = Metamorphic.YamlJson.Apply(json, new Random(1))!;
        Assert.Equal("--- a.yaml\npassword: \"Zq9-one\"\nport: 5432\n", Text(back)[..Text(back).IndexOf("--- b.yaml", StringComparison.Ordinal)]);

        var quoted = Metamorphic.Quoting.Apply(run, new Random(1))!;
        Assert.All(quoted.Scalars().Zip(run.Scalars()), p => Assert.True(p.First.Scalar.Text == p.Second.Scalar.Text && p.First.Scalar.Style != p.Second.Scalar.Style));

        var added = Metamorphic.AddKey.Apply(run, new Random(1))!;
        Assert.Single(added.Entries(), e => e.Entry.Key == Metamorphic.UnrelatedKey && ((GenScalar)e.Entry.Value).Text == Metamorphic.UnrelatedValue);
        Assert.Equal(run.Entries().Count() + 1, added.Entries().Count());

        var split = Metamorphic.Split.Apply(run, new Random(1))!;
        Assert.Equal(["a.yaml", "b.yaml", "b-part2.yaml"], split.Files.Select(f => f.Name));
        Assert.Equal("pin: 0123\n", GenRender.Render(split.Files[2]).Text);
        Assert.Null(Metamorphic.Split.Apply(new GenRun { Files = [run.Files[0]] }, new Random(1)));

        var reordered = Metamorphic.Reorder.Apply(run, new Random(1))!;
        Assert.Equal(run.Texts().Order(StringComparer.Ordinal), reordered.Texts().Order(StringComparer.Ordinal));
        Assert.NotEqual(Text(run), Text(reordered));
        // The comment travels with its entry.
        Assert.Contains("# a note\ntoken: 'Zq9-two'", Text(reordered), StringComparison.Ordinal);
    }

    /// <summary>The quoting rewrite's differences between <paramref name="make"/>(false) and <paramref name="make"/>(true), scanned without -v.</summary>
    private List<Metamorphic.Difference> QuotingDifferences(Func<bool, GenRun> make)
    {
        using var ws = new HarnessWorkspace();
        var (before, after) = (make(false), make(true));
        using var vb = new SimVault(before.Vault);
        using var va = new SimVault(after.Vault);
        var mb = ws.Write(before);
        var ob = HarnessRunner.Scan(TodayPipeline.Instance, ws, mb, vb, new HarnessRunner.ScanOptions(Real: false, Explain: false));
        var ma = ws.Write(after);
        var oa = HarnessRunner.Scan(TodayPipeline.Instance, ws, ma, va, new HarnessRunner.ScanOptions(Real: false, Explain: false));
        var differences = Metamorphic.Compare(Metamorphic.Quoting, before, mb, ob, after, ma, oa);
        output.WriteLine(string.Join("\n", differences));
        return differences;
    }

    private static GenEntry Entry(int id, string key, string text, GenStyle style = GenStyle.Plain, string kind = "") =>
        new() { KeyId = id, Key = key, Value = new GenScalar { Id = id + 1, Text = text, Style = style, Kind = kind } };

    private static GenFile File(string name, params GenEntry[][] docs) => new()
    {
        Name = name, Format = name.EndsWith(".jsonc", StringComparison.Ordinal) ? GenFormat.Jsonc : GenFormat.Yaml,
        Docs = [.. docs.Select(d => new GenDoc { Root = new GenMap { Entries = [.. d] } })],
    };

    /// <summary>
    /// 100k review (seeds 250818487, 500029417): quoting "~" makes it a secret (the plain-only null exclusion decides it),
    /// so the setting beside it gets a target and its rule is printed instead of "(no secret beside it to attach to)": a
    /// knock-on through the setting's target (B3b D2), not the copy relation.
    /// </summary>
    [UnixFact("an attach-setting rule is printed only for a full location, which is POSIX-only")]
    public void ASettingsRule_PrintedOnceASecretIsBesideIt_IsAKnockOnOfThatSecretsRule()
    {
        var differences = QuotingDifferences(quoted => new GenRun
        {
            Seed = 1,
            Files = [File("f1.yml", [Entry(1, "private_key", "~", quoted ? GenStyle.Double : GenStyle.Plain, "null"), Entry(3, "authScope", "server.pem", quoted ? GenStyle.Double : GenStyle.Plain, "file-name")])],
        });

        Assert.All(differences, d => Assert.NotNull(d.Explained));
        Assert.StartsWith("knock-on of 2: the plain-only null and boolean value exclusion", Assert.Single(differences, d => d.Pair.Id == 4).Explained);
    }

    /// <summary>
    /// Round 4 (GLM R4-M1): a setting's target is a value of its own mapping (SettingShapes.cs:447), so the target
    /// knock-on needs its cause there: a cause in the same file but another mapping is not one.
    /// </summary>
    [Fact]
    public void ATargetKnockOn_NeedsItsCauseInTheSettingsOwnMapping()
    {
        var rule = "suggestion File rule=sudo tswap extract rule add attach-setting '<path>#authScope@<n>' note=-";
        var noTarget = "suggestion File rule=- note=" + TswapCore.Extract.SettingShapes.NoTargetNote;
        var setting = new Metamorphic.Pair(4, "server.pem", "value", GenStyle.Plain, GenStyle.Plain, [noTarget], [rule], true)
            { File = "f1.yml", Parent = "f1.yml|d0|c0" };
        var cause = new Metamorphic.Pair(2, "~", "value", GenStyle.Plain, GenStyle.Double, ["item Value Left stored=False "], ["item Value Convert stored=True "], true)
            { File = "f1.yml", Parent = "f1.yml|d0|c0" };

        Assert.True(Metamorphic.Targets(setting, cause));
        Assert.False(Metamorphic.Targets(setting, cause with { Parent = "f1.yml|d0|c1" }));
        Assert.False(Metamorphic.Targets(setting, cause with { Parent = "f1.yml|d1|c0" }));
    }

    /// <summary>
    /// 100k review (seed 671507443): a Kubernetes data value (MTM=) is the encoded copy of 13; quoting 13 under
    /// passwordRounds changes it (the quoted-number rule), and the data value's F hit with it: a knock-on through its
    /// decoded text.
    /// </summary>
    [Fact]
    public void AKubernetesDataValue_IsACopyOfItsDecodedText_ForKnockOns()
    {
        var differences = QuotingDifferences(quoted => new GenRun
        {
            Seed = 2,
            Files =
            [
                File("f1.yaml",
                    [Entry(1, "services", "zqnine/app:1")],
                    [new GenEntry { KeyId = 3, Key = "data", Value = new GenMap { Entries = [Entry(4, "token", "MTM=", quoted ? GenStyle.Single : GenStyle.Plain, "k8s-data")] } },
                        Entry(6, "metadata", "app-zqnine"), Entry(8, "kind", "Secret", kind: "structure"), Entry(10, "apiVersion", "v1", kind: "structure")],
                    [Entry(12, "passwordRounds", "13", quoted ? GenStyle.Plain : GenStyle.Single, "number")]),
            ],
        });

        Assert.All(differences, d => Assert.NotNull(d.Explained));
        Assert.StartsWith("knock-on of 13: the quoted-number rule", Assert.Single(differences, d => d.Pair.Id == 5).Explained);
    }

    /// <summary>
    /// 100k review (seeds 297809833, 448437132): plain 11 under token_duration is stored only through its F hit, quoted
    /// "11" before it; F's one pass (ExtractScan.RuleF: an F hit adds no new value) then gives the JSON "11" its F hit only
    /// in the quoted case. The projection shows the F pass's pure repeat, so the YAML 11's difference is the quoted-number
    /// rule's and the JSON 11's its knock-on.
    /// </summary>
    [Fact]
    public void AValueStoredOnlyThroughF_ShowsItInItsFacts_SoItsCopysFHitIsAKnockOn()
    {
        var differences = QuotingDifferences(quoted => new GenRun
        {
            Seed = 3,
            Files = [File("f1.yml", [Entry(1, "token_duration", "11", quoted ? GenStyle.Plain : GenStyle.Double, "number")]), File("f0.jsonc", [Entry(3, "auth", "11", GenStyle.JsonString, "number")])],
            Vault = [new GenVaultEntry("planted-0", "11", GenVaultKind.SetAside, "Zq9zeasd-other")],
        });

        Assert.All(differences, d => Assert.NotNull(d.Explained));
        Assert.Equal("the quoted-number rule (Exclusions.IsCount, B5b item 5)", Assert.Single(differences, d => d.Pair.Id == 2).Explained);
        Assert.StartsWith("knock-on of 2: the quoted-number rule", Assert.Single(differences, d => d.Pair.Id == 4).Explained);
    }

    /// <summary>
    /// The brief's example: quoting <c>tokenExpiration: 3600</c> makes it stored (the quoted-number rule), so its repeat
    /// elsewhere changes too; the checker attributes the repeat's difference to the rule that caused it.
    /// </summary>
    [Fact]
    public void AKnockOn_IsAttributedToTheDecidedDifferenceThatCausedIt()
    {
        GenRun Run(GenStyle style) => new()
        {
            Seed = 1, Label = "knock-on",
            Files =
            [
                new GenFile
                {
                    Name = "a.yaml", Format = GenFormat.Yaml, Docs =
                    [
                        new GenDoc
                        {
                            Root = new GenMap
                            {
                                Entries =
                                [
                                    new GenEntry { KeyId = 1, Key = "tokenExpiration", Value = new GenScalar { Id = 2, Text = "3600", Style = style } },
                                    new GenEntry { KeyId = 3, Key = "zqsentinel_password", Value = new GenScalar { Id = 4, Text = "Zq9-companion-knock", Style = GenStyle.Plain } },
                                    new GenEntry { KeyId = 5, Key = "retries", Value = new GenScalar { Id = 6, Text = "3600", Style = GenStyle.Plain } },
                                ],
                            },
                        },
                    ],
                },
            ],
        };
        using var ws = new HarnessWorkspace();
        var before = Run(GenStyle.Plain);
        var after = Run(GenStyle.Double);
        using var vb = new SimVault([]);
        using var va = new SimVault([]);
        var mb = ws.Write(before);
        var ob = HarnessRunner.Scan(TodayPipeline.Instance, ws, mb, vb, new HarnessRunner.ScanOptions(Real: false, Explain: false));
        var ma = ws.Write(after);
        var oa = HarnessRunner.Scan(TodayPipeline.Instance, ws, ma, va, new HarnessRunner.ScanOptions(Real: false, Explain: false));

        var differences = Metamorphic.Compare(Metamorphic.Quoting, before, mb, ob, after, ma, oa);

        output.WriteLine(string.Join("\n", differences));
        Assert.Contains(differences, d => d.Pair.Id == 2 && d.Explained == "the quoted-number rule (Exclusions.IsCount, B5b item 5)");
        Assert.Contains(differences, d => d.Pair.Id == 6 && d.Explained == "knock-on of 2: the quoted-number rule (Exclusions.IsCount, B5b item 5)");
        Assert.All(differences, d => Assert.NotNull(d.Explained));
    }

    /// <summary>Final review GLM I2: a suggestion's rule text names its file and document; the comparison masks both.</summary>
    [Fact]
    public void ASuggestionsRuleText_IsComparedWithoutItsFileAndDocument()
    {
        Assert.Equal("suggestion Url rule=sudo tswap extract rule add attach-setting '<path>#data.token_ttl[0]@<n>' note=-",
            Metamorphic.Masked("suggestion Url rule=sudo tswap extract rule add attach-setting '/tmp/tswap-gen-x/f0.yml#data.token_ttl[0]@2' note=-"));
        // GLM R2-M3: a duplicated key path's location carries its duplicate ordinal too.
        Assert.Equal("suggestion Url rule=sudo tswap extract rule add attach-setting '<path>#token_url@<n>' note=-",
            Metamorphic.Masked("suggestion Url rule=sudo tswap extract rule add attach-setting '/tmp/tswap-gen-x/f0.yml#token_url@2~1' note=-"));
    }

    /// <summary>
    /// Final review GLM I3: a Compose list entry's decided differences are its value part's: <c>DB_PASSWORD=null</c> plain
    /// against double-quoted is the plain-only null exclusion, <c>API_TOKEN=0102</c> the leading-zero rule.
    /// </summary>
    [Theory]
    [InlineData("DB_PASSWORD=null", "the plain-only null and boolean value exclusion (Exclusions.cs:52-53)")]
    [InlineData("API_TOKEN=0102", "the leading-zero ambiguous-number rule (Detection.cs:300)")]
    public void AComposeEntrysQuotingDifference_IsDecidedByItsValuePart(string entry, string rule)
    {
        var pair = new Metamorphic.Pair(7, entry, "value", GenStyle.Plain, GenStyle.Double, ["value hits=K action=None"], ["value hits=K action=Converted"], true)
        {
            Kind = "env:x",
        };
        Assert.Equal(rule, Metamorphic.Quoting.Decided(pair));
    }

    /// <summary>GLM M5: a quoted boolean word's silence is the quoted-boolean silencer, cited by its rule.</summary>
    [Fact]
    public void AQuotedBooleansDifference_CitesTheQuotedBooleanSilencer()
    {
        var pair = new Metamorphic.Pair(7, "yes", "value", GenStyle.Plain, GenStyle.Single,
            ["value hits=None row=ValueExclusion silencer=-"], ["value hits=None row=None silencer=quoted-boolean"], true);
        Assert.Equal("the plain-only null and boolean value exclusion (Exclusions.cs:52-53) against the quoted-boolean silencer (Exclusions.cs:216, B5f D.3)",
            Metamorphic.Quoting.Decided(pair));
    }
}
