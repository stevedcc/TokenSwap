using System.Diagnostics;
using System.Text;
using System.Text.Json;
using TswapCore.Extract;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 3: the owner's goals, as permanent properties on generated runs. Properties 1 (never burn a
/// secret), 2 (every copy accounted for), 3 (no silent shape), 6 (B5g's net) and 7 (-v only explains) run on every run of
/// the corpus; property 4 (the vault only adds) on every <see cref="VaultEvery"/>-th run; property 5 (idempotent) and the
/// command's own stdout and stderr on the machine, on fewer runs. A violation is a decided exception
/// (<see cref="Properties.Decided"/>), an undecided quirk (<see cref="Undecided.Quirks"/>), or a failure, printed with the
/// seed and the shrunk run.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class PropertyTests(ITestOutputHelper output)
{
    /// <summary>Property 4 runs on every this many runs (each costs one more scan).</summary>
    public const int VaultEvery = 3;

    /// <summary>The machine test (property 5, and properties 1 and 7 on the command's own output) runs on every this many runs.</summary>
    public const int MachineEvery = 24;

    private static bool Unix => !OperatingSystem.IsWindows();

    /// <summary>Every fast property's violations on one run (property 4 when <paramref name="vault"/> is given).</summary>
    internal static List<Violation> Violations(HarnessWorkspace ws, PropertyRun r, GenVaultEntry? vault)
    {
        var all = new List<Violation>();
        all.AddRange(Properties.NeverBurn(r));
        all.AddRange(Properties.EveryCopy(r));
        all.AddRange(Properties.NoSilentShape(r));
        all.AddRange(Properties.ShortRepeatNet(r));
        all.AddRange(Properties.VerboseOnlyExplains(r));
        if (vault is not null)
            all.AddRange(Properties.VaultOnlyAdds(ws, r, vault));
        return all;
    }

    /// <summary>The known case that recognises <paramref name="v"/>, decided first; null when none does.</summary>
    internal static KnownCase? Known(Violation v, PropertyRun r) =>
        Properties.Decided.Concat(Undecided.Quirks).FirstOrDefault(k => k.Property == v.Property && k.Matches(v, r));

    /// <summary>Property 4's added entry for a run: one of its plantable values, current or previous by the seed.</summary>
    internal static GenVaultEntry? VaultEntry(GenRun run, int k)
    {
        var values = run.Scalars().Select(s => s.Scalar.Text).Where(t => HarnessMachine.Plantable(t) && !t.Contains('\n'))
            .Distinct(StringComparer.Ordinal).Where(t => run.Vault.All(v => v.Value != t)).ToList();
        if (values.Count == 0)
            return null;
        var value = values[(run.Seed + k) % values.Count];
        return new GenVaultEntry("added-" + k, value, k % 2 == 0 ? GenVaultKind.Current : GenVaultKind.Previous, $"{Sentinel.Mark}-added-other-{k}");
    }

    [Fact]
    public void TheOwnersGoals_HoldOnEveryGeneratedRun()
    {
        var watch = Stopwatch.StartNew();
        var counts = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var runs = 0;
        // The first run of each unexplained (property, code), each shrunk and reported.
        var failures = new Dictionary<(int, string), (GenRun Run, GenVaultEntry? Entry, Violation First)>();
        using var ws = new HarnessWorkspace();
        foreach (var run in DifferentialTests.Corpus())
        {
            var k = runs++;
            var entry = k % VaultEvery == 0 ? VaultEntry(run, k) : null;
            using var vault = new SimVault(run.Vault);
            var r = PropertyRun.Make(ws, run, vault);
            foreach (var v in Violations(ws, r, entry))
            {
                if (Known(v, r) is { } known)
                    counts[known.Name] = counts.GetValueOrDefault(known.Name) + 1;
                else
                    failures.TryAdd((v.Property, v.Code), (run, entry, v));
            }
        }
        output.WriteLine($"properties: {runs} runs (property 4 on one run in {VaultEvery}) in {watch.Elapsed.TotalSeconds:F1} s");
        foreach (var (name, n) in counts)
            output.WriteLine($"  {n} x {name}");
        var reports = failures.Values.Take(6).Select(f => Report(ws, f.Run, f.Entry, f.First)).ToList();
        Assert.True(reports.Count == 0, $"{failures.Count} unexplained kinds of violation:\n\n" + string.Join("\n\n", reports));
    }

    /// <summary>The first unexplained violation's run, shrunk while it still shows an unexplained one of that property and code.</summary>
    private static string Report(HarnessWorkspace ws, GenRun run, GenVaultEntry? entry, Violation first)
    {
        bool Fails(GenRun candidate)
        {
            using var vault = new SimVault(candidate.Vault);
            var r = PropertyRun.Make(ws, candidate, vault);
            var added = entry is null ? null : entry with { };
            return Violations(ws, r, added).Any(v => v.Property == first.Property && v.Code == first.Code && Known(v, r) is null);
        }
        var shrunk = GenShrinker.Shrink(run, Fails);
        using var sv = new SimVault(shrunk.Vault);
        var sr = PropertyRun.Make(ws, shrunk, sv);
        var violations = Violations(ws, sr, entry).Where(v => v.Property == first.Property && Known(v, sr) is null).ToList();
        var b = new StringBuilder();
        b.Append($"property {first.Property} fails on {run.Label} (seed {run.Seed}): {first}\n");
        if (entry is not null)
            b.Append($"(property 4 added {entry})\n");
        b.Append("shrunk:\n").Append(shrunk.Describe());
        b.Append("--- violations on the shrunk run ---\n").Append(string.Join("\n", violations));
        return b.ToString();
    }

    // ------------------------------------------------------------------ on the machine

    /// <summary>
    /// Property 5 (idempotent) and properties 1 and 7 on the command's own stdout and stderr: every
    /// <see cref="MachineEvery"/>-th run of the corpus on the simulated-hardware machine, its vault planted through the
    /// commands. Dry runs with and without -v, text and --json; a real run (the run's --convert choice on the command line);
    /// then a second real run with no --convert, which must change no file byte and no vault record.
    /// </summary>
    [Fact]
    public void TheOwnersGoals_HoldOnTheMachine()
    {
        var watch = Stopwatch.StartNew();
        var runs = 0;
        var failures = new List<string>();
        var counts = new MachineCounts();
        using var ws = new HarnessWorkspace();
        foreach (var (run, k) in DifferentialTests.Corpus().Select((r, k) => (r, k)))
        {
            if (k % MachineEvery != 0)
                continue;
            runs++;
            // No decided exception or quirk covers these (the -v header quirk is recognised inside OnTheMachine).
            if (OnTheMachine(ws, run, counts).FirstOrDefault() is { } v)
                failures.Add($"{run.Label} (seed {run.Seed}): {v}\n{run.Describe()}");
            if (failures.Count >= 3)
                break;
        }
        output.WriteLine($"properties on the machine: {runs} runs (one in {MachineEvery}) in {watch.Elapsed.TotalSeconds:F1} s; "
            + $"{counts.Wrote} first real runs changed a file, {counts.Converted} passed --convert; real exits "
            + string.Join(", ", counts.Exits.Select(e => $"{e.Key}: {e.Value}")));
        Assert.True(failures.Count == 0, string.Join("\n\n", failures));
    }

    /// <summary>The machine run's violations of properties 1, 5 and 7.</summary>
    internal static List<Violation> OnTheMachine(HarnessWorkspace ws, GenRun run, MachineCounts? counts = null)
    {
        using var vault = new SimVault(run.Vault);
        var r = PropertyRun.Make(ws, run, vault);
        var (choice, simIds) = HarnessRunner.ChoiceOf(ws, r.Files, vault);
        using var f = new ScanFixture();
        HarnessMachine.Plant(f, run);
        var paths = HarnessMachine.Write(f, run);
        string[] Convert(JsonElement? report)
        {
            if (choice is null)
                return [];
            if (choice.All)
                return ["--convert", "all"];
            var machineIds = report is { } json && json.TryGetProperty("possiblySettings", out var list)
                ? list.EnumerateArray().Select(s => s.GetProperty("id").GetString()!).ToList() : [];
            var args = new List<string>();
            foreach (var t in choice.Targets)
            {
                if (t.Location is { } location)
                    args.AddRange(["--convert", f.Root + location[ws.Root.Length..]]);
                else if (simIds.ToList().IndexOf(t.Id!) is var at and >= 0 && at < machineIds.Count)
                    args.AddRange(["--convert", machineIds[at]]);
            }
            return [.. args];
        }
        var outputs = new List<(string, string)>();
        var violations = new List<Violation>();
        (int Exit, string Out, string Err) Dry(bool verbose, bool json, string[] convert)
        {
            f.Machine.Verbose = verbose;
            var o = f.Run([.. json ? ["--dry-run", "--json"] : new[] { "--dry-run" }, .. convert, .. paths]);
            var label = $"machine dry {(json ? "json" : "text")}{(verbose ? " -v" : "")}";
            outputs.Add((label, o.Out));
            outputs.Add((label + " stderr", o.Err));
            return o;
        }
        var first = Dry(false, json: true, []);
        JsonElement? report = null;
        try
        {
            report = JsonDocument.Parse(first.Out).RootElement.Clone();
        }
        catch (JsonException)
        {
            // A refusal prints no report: no IDs to choose.
        }
        var convert = Convert(report);
        var text = Dry(false, json: false, convert);
        var textV = Dry(true, json: false, convert);
        var json = Dry(false, json: true, convert);
        var jsonV = Dry(true, json: true, convert);
        // The -v header quirk (Undecided.Quirks) is the same quirk here: a header left with no lines is dropped first.
        var stripped = Properties.WithoutExplanations(textV.Out);
        if (stripped != text.Out && Properties.WithoutEmptyHeaders(stripped) != text.Out)
            violations.Add(new Violation(7, "text", "machine dry text", "stdout with -v, its why and silenced lines removed, isn't stdout without -v:\n"
                + Properties.Diff(stripped, text.Out)));
        if (Properties.JsonWithoutExplanations(jsonV.Out) != Properties.JsonWithoutExplanations(json.Out))
            violations.Add(new Violation(7, "json", "machine dry json", "--json with -v, why and silenced removed, isn't --json without -v"));
        foreach (var (a, b, what) in new[] { (textV, text, "text"), (jsonV, json, "json") })
            if (WithoutBanner(a.Err) != WithoutBanner(b.Err) || a.Exit != b.Exit)
                violations.Add(new Violation(7, "stderr", "machine dry " + what, $"stderr or exit differs with -v (exit {a.Exit} and {b.Exit}):\n" + Properties.Diff(WithoutBanner(a.Err), WithoutBanner(b.Err))));

        // The real run (-v, text or --json by the seed), then property 5's second run over its output.
        f.Machine.Verbose = true;
        var before = Snapshot(f.Root, ".git");
        var realJson = run.Seed % 2 == 0;
        var real = f.Run([.. realJson ? ["--json"] : Array.Empty<string>(), .. convert, .. paths]);
        outputs.Add(("machine real " + (realJson ? "json -v" : "text -v"), real.Out));
        outputs.Add(("machine real stderr -v", real.Err));
        violations.AddRange(Properties.NeverBurn(r, outputs));
        var files = Snapshot(f.Root, ".git");
        var records = Snapshot(f.Machine.RecordsDir);
        if (counts is not null)
        {
            counts.Exits[real.Exit] = counts.Exits.GetValueOrDefault(real.Exit) + 1;
            counts.Wrote += before.Any(b => !files.TryGetValue(b.Key, out var a) || !a.AsSpan().SequenceEqual(b.Value)) ? 1 : 0;
            counts.Converted += convert.Length > 0 ? 1 : 0;
        }
        f.Machine.Verbose = false;
        var again = f.Run([.. paths]);
        var filesAfter = Snapshot(f.Root, ".git");
        var recordsAfter = Snapshot(f.Machine.RecordsDir);
        foreach (var (name, bytes) in files.Concat(records))
        {
            var after = filesAfter.GetValueOrDefault(name) ?? recordsAfter.GetValueOrDefault(name);
            if (after is null || !after.AsSpan().SequenceEqual(bytes))
                violations.Add(new Violation(5, "changed", name, $"the second real run (exit {again.Exit}) changed {(after is null ? "(removed)" : "its bytes")}"));
        }
        foreach (var name in filesAfter.Keys.Concat(recordsAfter.Keys).Where(n => !files.ContainsKey(n) && !records.ContainsKey(n)))
            violations.Add(new Violation(5, "added", name, $"the second real run (exit {again.Exit}) wrote a new file"));
        return violations;
    }

    /// <summary>What the machine runs did, printed so a vacuous run shows.</summary>
    internal sealed class MachineCounts
    {
        public SortedDictionary<int, int> Exits { get; } = [];
        public int Wrote { get; set; }
        public int Converted { get; set; }
    }

    /// <summary>Stderr without test mode's <c>[TEST MODE]</c> banner line (ExplainTests.cs:395-397).</summary>
    private static string WithoutBanner(string err) =>
        string.Join("\n", err.Split('\n').Where(l => !l.Contains("[TEST MODE]", StringComparison.Ordinal)));

    /// <summary>Every file under <paramref name="root"/> (but <paramref name="skip"/>), by its path, with its bytes.</summary>
    private static Dictionary<string, byte[]> Snapshot(string root, string? skip = null)
    {
        var all = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        if (!Directory.Exists(root))
            return all;
        foreach (var path in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
        {
            var relative = Path.GetRelativePath(root, path);
            if (skip is not null && (relative == skip || relative.StartsWith(skip + Path.DirectorySeparatorChar, StringComparison.Ordinal)))
                continue;
            all[path] = File.ReadAllBytes(path);
        }
        return all;
    }
}
