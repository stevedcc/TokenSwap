using System.Diagnostics;
using TswapCore.Extract;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>How many generated runs the harness checks: the default suite's, or <c>TSWAP_GEN_RUNS</c> outside CI.</summary>
internal static class GenBudget
{
    /// <summary>The default suite's random runs (the systematic part comes on top).</summary>
    public const int DefaultRandomRuns = 250;

    /// <summary>The random runs checked: <c>TSWAP_GEN_RUNS</c> when set to a positive number, else <see cref="DefaultRandomRuns"/>.</summary>
    public static int RandomRuns =>
        int.TryParse(Environment.GetEnvironmentVariable("TSWAP_GEN_RUNS"), out var n) && n > 0 ? n : DefaultRandomRuns;

    /// <summary>The seed of the <paramref name="k"/>-th random run.</summary>
    public static int Seed(int k) => 7919 * (k + 1);
}

/// <summary>
/// Brief B6a (#580), item 1: the whole-run generator. The seeded corpus reaches every rule the coverage list names; the
/// simulated vault behaves as the real view does for every member the scan uses; the same seed makes the same run; and a
/// failure shrinks.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class GeneratorTests(ITestOutputHelper output)
{
    /// <summary>
    /// The coverage assertion: the systematic part and the default random part together reach every <see cref="RuleHits"/>
    /// flag, every exclusion row, every K-only silencer and each named path at least once.
    /// </summary>
    [Fact]
    public void TheSeededCorpus_ReachesEveryRuleTheCoverageListNames() => ReachesEverything(Unix);

    /// <summary>
    /// C1 of the final review: the generator's Windows mode (no --convert by full location) run here, so the Windows leg's
    /// coverage assertion is proved on every platform.
    /// </summary>
    [Fact]
    public void OffUnix_TheSeededCorpus_ReachesEveryRuleTheCoverageListNamesThere() => ReachesEverything(unix: false);

    private void ReachesEverything(bool unix)
    {
        var watch = Stopwatch.StartNew();
        var coverage = new Coverage();
        var scans = 0;
        using var ws = new HarnessWorkspace();
        foreach (var run in DifferentialTests.Corpus(unix))
        {
            var m = ws.Write(run);
            using var vault = new SimVault(run.Vault);
            coverage.Add(HarnessRunner.Scan(TodayPipeline.Instance, ws, m, vault));
            scans++;
        }
        output.WriteLine($"coverage ({(unix ? "Unix" : "off Unix")}): {scans} runs in {watch.Elapsed.TotalSeconds:F1} s; {coverage.Text()}");
        var missing = coverage.Missing(unix);
        Assert.True(missing.Count == 0, "never reached: " + string.Join(", ", missing) + "\n" + coverage.Text());
    }

    private static bool Unix => !OperatingSystem.IsWindows();

    /// <summary>The same seed gives the same run, text for text.</summary>
    [Fact]
    public void TheSameSeed_MakesTheSameRun()
    {
        for (var k = 0; k < 20; k++)
            Assert.Equal(RunGenerator.Random(GenBudget.Seed(k), true).Describe(), RunGenerator.Random(GenBudget.Seed(k), true).Describe());
        Assert.Equal(RunGenerator.Systematic().Take(50).Select(r => r.Describe()), RunGenerator.Systematic().Take(50).Select(r => r.Describe()));
    }

    /// <summary>
    /// Every scalar the model writes is read back as the model says: its value (YAML and JSON alike), and the model id of each
    /// scalar, key and comment is found at its span, so a judgement maps back to the generator's scalar.
    /// </summary>
    [Fact]
    public void TheRenderedFiles_ReadBackAsTheModel()
    {
        foreach (var run in RunGenerator.Systematic().Concat(Enumerable.Range(0, 200).Select(k => RunGenerator.Random(GenBudget.Seed(k), true))))
            foreach (var file in run.Files)
            {
                var rendered = GenRender.Render(file);
                var read = file.Format is GenFormat.Yaml ? YamlScalarReader.Read(rendered.Text)
                    : JsonScalarReader.Read(System.Text.Encoding.UTF8.GetBytes(rendered.Text));
                Assert.True(read.Failure is null, $"{run.Label} {file.Name}: not read ({read.Failure})\n{run.Describe()}");
                var byId = GenRun.Nodes(new GenMap { Entries = [.. file.Docs.Select(d => new GenEntry { KeyId = 0, Key = "", Value = d.Root })] })
                    .OfType<GenScalar>().ToDictionary(s => s.Id);
                foreach (var scalar in read.Scalars.Where(s => !s.IsKey && !s.Empty))
                {
                    var id = rendered.IdAt(scalar.Start, comment: false);
                    Assert.True(id is not null && byId.ContainsKey(id.Value), $"{run.Label} {file.Name}: a scalar at {scalar.Line}:{scalar.Column} has no model id\n{run.Describe()}");
                    var model = byId[id!.Value];
                    var expected = model.ReadValue(rendered.Styles.GetValueOrDefault(model.Id, model.Style));
                    Assert.True(expected == scalar.Value, $"{run.Label} {file.Name}: scalar {id} reads [{scalar.Value}], the model says [{expected}]\n{run.Describe()}");
                }
                foreach (var comment in read.Comments)
                    Assert.True(rendered.IdAt(comment.Start, comment: true) is not null, $"{run.Label} {file.Name}: a comment has no model id");
            }
    }

    /// <summary>
    /// The simulated vault answers as the real view (ExtractVaultView over a planted machine) for every member the scan uses:
    /// Find, ContainsStored, LiveNames, Fields, WriteStamp (whether there is one), the index and the matcher (Matches and
    /// RedactName), over every text of the run, its files and each value's parts; and a scan with either gives the same items.
    /// </summary>
    [Fact]
    public void TheSimulatedVault_BehavesAsTheRealView()
    {
        var runs = Enumerable.Range(0, 400).Select(k => RunGenerator.Random(GenBudget.Seed(k), Unix)).Where(r => r.Vault.Count > 0)
            .Take(8).ToList();
        // Every kind of vault entry, a short value among them.
        var kinds = new GenRun { Label = "every kind", Files = runs[0].Files };
        kinds.Vault.AddRange([
            new GenVaultEntry("k-current", "Zq9-kinds-current", GenVaultKind.Current, ""),
            new GenVaultEntry("k-burned", "Zq9-kinds-burned", GenVaultKind.Burned, ""),
            new GenVaultEntry("k-previous", "Zq9-kinds-previous", GenVaultKind.Previous, "Zq9-kinds-now"),
            new GenVaultEntry("k-aside", "Zq9-kinds-aside", GenVaultKind.SetAside, "Zq9-kinds-aside-now"),
            new GenVaultEntry("k-short", "30", GenVaultKind.Current, ""),
        ]);
        runs.Add(kinds);
        Assert.True(runs.Count >= 6 && runs.SelectMany(r => r.Vault).Select(v => v.Kind).Distinct().Count() == 4, "the sample's vault kinds");
        using var ws = new HarnessWorkspace();
        foreach (var run in runs)
        {
            using var f = new ScanFixture();
            HarnessMachine.Plant(f, run);
            var paths = HarnessMachine.Write(f, run);
            var m = ws.Write(run);
            using var sim = new SimVault(run.Vault);
            var probes = Probes(run, m).ToList();
            var differences = new List<string>();
            HarnessMachine.WithRealView(f, paths, real =>
            {
                try
                {
                    Compare(real, sim, run, probes, differences);
                    var withReal = HarnessRunner.Scan(TodayPipeline.Instance, ws, m, real);
                    var withSim = HarnessRunner.Scan(TodayPipeline.Instance, ws, m, sim);
                    if (Summary(withReal) != Summary(withSim))
                        differences.Add($"the scan differs:\nreal:\n{Summary(withReal)}\nsimulated:\n{Summary(withSim)}");
                    // Item 2: the whole projection too.
                    differences.AddRange(Projection.Diff(Projection.Of(withReal, m), Projection.Of(withSim, m)).Select(d => "projection: " + d));
                }
                catch (Exception ex)
                {
                    differences.Add("the check threw: " + ex);
                }
            });
            Assert.True(differences.Count == 0, $"{run.Label}: the simulated vault differs from the real view:\n" + string.Join("\n", differences.Take(20)) + "\n" + run.Describe());
        }
    }

    /// <summary>Every text of the run, its files' texts, each value's halves and each vault value, and two texts holding none.</summary>
    private static IEnumerable<string> Probes(GenRun run, Materialised m)
    {
        foreach (var text in run.Texts().Concat(run.Vault.SelectMany(v => new[] { v.Value, v.Other })).Concat(m.Files.Values.Select(f => f.Rendered.Text)))
        {
            yield return text;
            if (text.Length >= 4)
            {
                yield return text[..(text.Length / 2)];
                yield return "x " + text + " y";
            }
        }
        yield return "";
        yield return "nothing-stored-here";
        yield return SimVault.SetAsideFirst;
    }

    private static void Compare(IExtractVault real, IExtractVault sim, GenRun run, List<string> probes, List<string> differences)
    {
        if (!real.LiveNames.SetEquals(sim.LiveNames))
            differences.Add($"LiveNames: real [{string.Join(", ", real.LiveNames)}], simulated [{string.Join(", ", sim.LiveNames)}]");
        foreach (var name in real.LiveNames.Concat(["no-such-secret"]))
        {
            var (rf, sf) = (real.Fields(name), sim.Fields(name));
            static string Show(TswapCore.Fields.FieldSet? set) =>
                set is null ? "null" : string.Join(", ", set.Entries.Select(e => $"{e.Name}={e.Value} deleted {e.Deleted}"));
            if (Show(rf) != Show(sf))
                differences.Add($"Fields({name}): real [{Show(rf)}], simulated [{Show(sf)}]");
            if ((real.WriteStamp(name) is null) != (sim.WriteStamp(name) is null))
                differences.Add($"WriteStamp({name}): real {real.WriteStamp(name) is null}, simulated {sim.WriteStamp(name) is null} (null)");
        }
        foreach (var text in probes.Distinct())
        {
            if (!Equals(real.Find(text), sim.Find(text)))
                differences.Add($"Find([{text}]): real {Show(real.Find(text))}, simulated {Show(sim.Find(text))}");
            if (real.ContainsStored(text) != sim.ContainsStored(text))
                differences.Add($"ContainsStored([{text}]): real {real.ContainsStored(text)}");
            if (!real.Matcher.Matches(text).SequenceEqual(sim.Matcher.Matches(text)))
                differences.Add($"Matcher.Matches([{text}]) differs");
            if (real.Matcher.RedactName(text) != sim.Matcher.RedactName(text))
                differences.Add($"Matcher.RedactName([{text}]): real [{real.Matcher.RedactName(text)}], simulated [{sim.Matcher.RedactName(text)}]");
            if (!real.Index.Scan(text).Select(h => (h.Name, h.IsPrevious, h.Kind, h.Start, h.Length)).SequenceEqual(
                    sim.Index.Scan(text).Select(h => (h.Name, h.IsPrevious, h.Kind, h.Start, h.Length))))
                differences.Add($"Index.Scan([{text}]) differs");
        }
    }

    private static string Show(VaultMatch? m) => m is null ? "null" : $"{m.Name} {m.Kind} burned {m.Burned}";

    /// <summary>A scan's items as text (item 1's comparison; item 2's projection is finer).</summary>
    internal static string Summary(PipelineOutcome outcome) =>
        outcome.Result is not { } result ? "refused: " + outcome.Refusal
        : string.Join("\n", result.Items.Select(i => $"{i.File.DisplayPath.Text} {i.Line}:{i.Column} {i.Source} {i.Action} {i.Reason} {i.Reused} " +
            $"previous {i.Previous} burned {i.Burned} held {i.HeldRepeat} aside {i.SetAsideOn is not null}"))
          + "\nsuggestions " + string.Join(", ", result.Suggestions.Select(s => $"{s.Item.Line}:{s.Item.Column} {s.Shape}"))
          + "\nexit " + TswapCli.Commands.ExtractCommand.ExitCode(result);

    /// <summary>
    /// Shrinking: a failure that needs one scalar's value, one vault entry and the operator's key word shrinks to a run with
    /// one file, one document holding that one entry, that vault entry, that rule and no choice.
    /// </summary>
    [Fact]
    public void AFailure_ShrinksToWhatItNeeds()
    {
        var run = Enumerable.Range(0, 400).Select(k => RunGenerator.Random(GenBudget.Seed(k), true))
            .First(r => r.Files.Count >= 2 && r.Vault.Count >= 2 && r.Operator?.KeyWords.Count > 0 && r.Scalars().Count() > 6);
        var needle = run.Scalars().Last(s => s.Scalar.Kind is not "companion").Scalar;
        var vault = run.Vault[0];
        bool Fails(GenRun r) => r.Scalars().Any(s => s.Scalar.Text == needle.Text) && r.Vault.Contains(vault)
            && r.Operator?.KeyWords.Contains(GenCatalog.OperatorWord) == true;
        Assert.True(Fails(run), "the starting run fails");
        var shrunk = GenShrinker.Shrink(run, Fails);
        Assert.True(Fails(shrunk), "the shrunk run still fails");
        Assert.Single(shrunk.Files);
        Assert.Single(shrunk.Files[0].Docs);
        Assert.True(shrunk.Scalars().Count() == 1, "one scalar left:\n" + shrunk.Describe());
        Assert.Equal([vault], shrunk.Vault);
        Assert.Equal([GenCatalog.OperatorWord], shrunk.Operator!.KeyWords);
        Assert.True(shrunk.Operator.ExcludeKeys.Count + shrunk.Operator.ExcludePaths.Count + shrunk.Operator.ValuePrefixes.Count == 0, "other rules left");
        Assert.Null(shrunk.RepositoryWords);
        Assert.Equal(GenConvertKind.None, shrunk.Convert.Kind);
    }

    /// <summary>GLM M2 of the final review: the required silencers are the code's own, all seven today.</summary>
    [Fact]
    public void TheRequiredSilencers_AreEverySilencerTheCodeNames() =>
        Assert.Equal(
            [Silencers.ConfigurationWord, Silencers.Count, Silencers.Duration, Silencers.Placeholder, Silencers.QuotedBoolean, Silencers.Reference, Silencers.Template],
            Coverage.Required().Where(f => f.StartsWith("silencer:", StringComparison.Ordinal)).Select(f => f["silencer:".Length..]).Order(StringComparer.Ordinal));

    /// <summary>
    /// Final review GLM I1 / MiMo M1: in every run of the corpus, the 8 characters from each sentinel on (the sentinel and its
    /// tag) and the windows holding its whole tag (review R2-M2) belong to one value only (repeats of a value are that value), so property 1's windows name one value.
    /// </summary>
    [Fact]
    public void EverySentinel_StartsAWindowOnlyOneValueOfItsRunHolds()
    {
        foreach (var run in DifferentialTests.Corpus())
        {
            var texts = run.Scalars().Select(s => s.Scalar.Text).Concat(run.Vault.SelectMany(v => new[] { v.Value, v.Other }))
                .Concat(run.Entries().SelectMany(e => new[] { e.Entry.Key, e.Entry.Comment, e.Entry.Trailing }).OfType<string>())
                // An env entry's name and value are texts of their own too (the env-name check's name holds a stored value).
                .SelectMany(t => t.IndexOf('=') is > 0 and var eq ? new[] { t, t[..eq], t[(eq + 1)..] } : [t])
                .Where(Sentinel.Carries).Distinct(StringComparer.Ordinal).ToList();
            var owners = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var text in texts)
                foreach (var (at, window) in AtTheSentinel(text))
                {
                    // A text holding another (a repeat inside longer text, an env entry) is that value's copy, not a clash.
                    if (owners.TryGetValue(window, out var owner) && owner != text && !text.Contains(owner, StringComparison.Ordinal)
                        && !owner.Contains(text, StringComparison.Ordinal) && TokenAt(owner, window) != TokenAt(text, window))
                        Assert.Fail($"{run.Label}: [{owner}] and [{text}] both hold [{window}]");
                    owners.TryAdd(window, text);
                }
        }
    }

    private static IEnumerable<(int, string)> AtTheSentinel(string text)
    {
        for (var at = text.IndexOf(Sentinel.Mark, StringComparison.OrdinalIgnoreCase); at >= 0 && at + 8 <= text.Length;
             at = text.IndexOf(Sentinel.Mark, at + 1, StringComparison.OrdinalIgnoreCase))
        {
            yield return (at, text.Substring(at, 8));
            // Review R2-M2: the windows holding the whole tag are property 1's too.
            for (var i = at + 1; i <= at + 3 && i + 8 <= text.Length; i++)
                yield return (i, text.Substring(i, 8));
        }
    }

    /// <summary>
    /// The token around <paramref name="window"/>'s first occurrence (to white space, quotes, <c>=</c>, <c>,</c>, <c>:</c> or <c>_</c>, as an env name holds a value):
    /// two texts with the same token there both copy one value (an env entry, an embedded block, a value inside longer text).
    /// </summary>
    private static string TokenAt(string text, string window)
    {
        const string Delimiters = " \t\n\r\"'=,:_";
        var at = text.IndexOf(window, StringComparison.OrdinalIgnoreCase);
        var start = at;
        while (start > 0 && !Delimiters.Contains(text[start - 1]))
            start--;
        var end = at + window.Length;
        while (end < text.Length && !Delimiters.Contains(text[end]))
            end++;
        return text[start..end];
    }

    /// <summary>Property 1's windows: from the sentinel on, the sentinel and its whole tag; never one starting before it.</summary>
    [Fact]
    public void PropertyOnesWindows_HoldTheWholeSentinel()
    {
        // 100k review: a window starting before the sentinel holds only part of the tag, so another value prints it too.
        Assert.Equal(["zq9abcde"], Properties.SentinelWindows("https://zq9abcde.example.com"));
        Assert.Null(Properties.Leak("https://zq9abcde.example.com", "key https://zq9vwxyz.example.com printed"));
        Assert.Equal(["Zq9abcde"], Properties.SentinelWindows("Zq9abcde-hunter!"));
        Assert.Null(Properties.Leak("Zq9abcde-hunter!", "the value before planted-1's, Zq9abcdx and hunter! printed"));
        Assert.Equal("Zq9abcde", Properties.Leak("Zq9abcde-hunter!", "key zq9ABCDE printed"));
    }

    /// <summary>
    /// Review R2-M2: property 1 also checks the 8-character windows holding a sentinel's whole tag without the whole
    /// sentinel (starting 1 to 3 characters after it): the tag is unique in its run. The tag alone (5 characters) is not.
    /// </summary>
    [Fact]
    public void PropertyOnesTagWindows_HoldTheWholeTag()
    {
        Assert.Equal(["q9abcde-", "9abcde-h", "abcde-hu"], Properties.TagWindows("Zq9abcde-hunter!"));
        Assert.Equal(["q9abcdef", "9abcdefg", "abcdefgh"], Properties.TagWindows("xZq9abcdefgh"));
        Assert.Equal(["q9abcdef", "9abcdefg"], Properties.TagWindows("xZq9abcdefg"));
        Assert.Equal("abcde-hu", Properties.Leak("Zq9abcde-hunter!", "printed ABCDE-HU here"));
        Assert.Null(Properties.Leak("Zq9abcde-hunter!", "printed abcde and -hunter! apart"));
    }

    /// <summary>
    /// 100k review (seeds 290223431, 515669442): another value's text printed as a key path shares the 5 characters before
    /// a sentinel (<c>ps://</c>, <c> zqp_</c>) but not the tag; property 1 doesn't count it as this value's.
    /// </summary>
    [Fact]
    public void AnotherValuesKeyPath_SharingTheTextBeforeTheSentinel_IsNoLeak()
    {
        GenScalar V(int id, string text, GenStyle style = GenStyle.Plain) => new() { Id = id, Text = text, Style = style };
        GenFile F(string name, GenFormat format, params GenEntry[] entries) =>
            new() { Name = name, Format = format, Docs = [new GenDoc { Root = new GenMap { Entries = [.. entries] } }] };
        GenRun[] runs =
        [
            new()
            {
                Seed = 1,
                Files =
                [
                    F("f1.jsonc", GenFormat.Jsonc, new GenEntry { KeyId = 1, Key = "https://zq9iytld.example.com/oauth/token", Value = V(2, "TODO", GenStyle.JsonString) }),
                    F("f0.yml", GenFormat.Yaml, new GenEntry { KeyId = 3, Key = "token_seconds", Value = V(4, "https://zq9gyuph.example.com/oauth/token", GenStyle.Double) }),
                ],
            },
            new()
            {
                Seed = 2,
                Files =
                [
                    F("f2.yml", GenFormat.Yaml, new GenEntry { KeyId = 1, Key = "clientsecret", Value = V(2, "was zqp_Zq9einswKywpB before", GenStyle.Double) }),
                    F("f1.yml", GenFormat.Yaml, new GenEntry { KeyId = 3, Key = "zqp_Zq9iytldxhabQ", Value = V(4, "https://zq9vltsr.example.com/webhook/AuZq9ojiof") }),
                ],
            },
        ];
        foreach (var run in runs)
        {
            using var ws = new HarnessWorkspace();
            using var vault = new SimVault([]);
            var r = PropertyRun.Make(ws, run, vault);
            Assert.Empty(Properties.NeverBurn(r));
        }
    }

    /// <summary>
    /// Review R2-M2: a long value with a random tail (vendor token, JWT, entropy, capability and hook URLs) ends with a second
    /// sentinel and tag (<see cref="GenCatalog.TailTag"/>'s range), so a fragment of its end is checked too.
    /// </summary>
    [Fact]
    public void LongRandomValues_EndWithASecondSentinel()
    {
        foreach (var kind in new[] { "vendor-token", "jwt", "entropy", "capability-url", "hook-url" })
            for (var n = 0; n < 40; n++)
            {
                var (text, _, _) = GenCatalog.Value(kind, n, new Random(n));
                Assert.EndsWith(Sentinel.Mark + GenCatalog.Tag(GenCatalog.TailTag + n), text, StringComparison.OrdinalIgnoreCase);
                Assert.NotNull(Properties.Leak(text, "the end printed: " + text[^10..]));
            }
    }
}
