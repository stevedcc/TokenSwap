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
/// (<see cref="Properties.Decided"/>, the owner's of brief B6c among them) or a failure, printed with the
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
        Properties.Decided.FirstOrDefault(k => k.Property == v.Property && k.Matches(v, r));

    /// <summary>Property 4's added entry for a run: one of its plantable values, current or previous by the seed.</summary>
    internal static GenVaultEntry? VaultEntry(GenRun run, int k)
    {
        var values = run.Scalars().Select(s => s.Scalar.Text).Where(t => HarnessMachine.Plantable(t) && !t.Contains('\n'))
            .Distinct(StringComparer.Ordinal).Where(t => run.Vault.All(v => v.Value != t)).ToList();
        if (values.Count == 0)
            return null;
        var value = values[(run.Seed + k) % values.Count];
        return new GenVaultEntry("added-" + k, value, k % 2 == 0 ? GenVaultKind.Current : GenVaultKind.Previous, $"{Sentinel.Mark}{GenCatalog.Tag(GenCatalog.AddedTag + k)}-added-other");
    }

    [Fact]
    public void TheOwnersGoals_HoldOnEveryGeneratedRun()
    {
        var watch = Stopwatch.StartNew();
        var counts = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var runs = 0;
        // The first run of each unexplained (property, code), each shrunk and reported.
        var failures = new Dictionary<(int, string), (GenRun Run, GenVaultEntry? Entry, Violation First)>();
        // Every unexplained violation, by seed (so one kind's failure never hides another's).
        var all = new List<string>();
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
                    counts[$"[{known.Tag}] {known.Name}"] = counts.GetValueOrDefault($"[{known.Tag}] {known.Name}") + 1;
                else
                {
                    all.Add($"{run.Label} (seed {run.Seed}): {v}");
                    failures.TryAdd((v.Property, v.Code), (run, entry, v));
                }
            }
        }
        output.WriteLine($"properties: {runs} runs (property 4 on one run in {VaultEvery}) in {watch.Elapsed.TotalSeconds:F1} s");
        foreach (var (name, n) in counts)
            output.WriteLine($"  {n} x {name}");
        foreach (var known in Properties.Decided.Where(k => !counts.ContainsKey($"[{k.Tag}] {k.Name}")))
            output.WriteLine($"  0 x [{known.Tag}] {known.Name}");
        var reports = failures.Values.Select(f => Report(ws, f.Run, f.Entry, f.First)).ToList();
        Assert.True(reports.Count == 0, $"{all.Count} unexplained violations, {failures.Count} kinds (property, code):\n" + string.Join("\n", all.Take(300))
            + "\n\nthe first of each kind, shrunk:\n\n" + string.Join("\n\n", reports));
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
        var counts = new MachineCounts();
        // Every unexplained violation (seed and line), and the first run of each (property, code) to shrink.
        var all = new List<string>();
        var firsts = new Dictionary<(int, string), (GenRun Run, Violation First)>();
        using var ws = new HarnessWorkspace();
        foreach (var (run, k) in DifferentialTests.Corpus().Select((r, k) => (r, k)))
        {
            if (k % MachineEvery != 0)
                continue;
            runs++;
            // No decided exception covers these (the -v header case is recognised inside OnTheMachine).
            foreach (var v in OnTheMachine(ws, run, counts))
            {
                all.Add($"{run.Label} (seed {run.Seed}): {v}");
                firsts.TryAdd((v.Property, v.Code), (run, v));
            }
        }
        output.WriteLine($"properties on the machine: {runs} runs (one in {MachineEvery}) in {watch.Elapsed.TotalSeconds:F1} s; "
            + $"{counts.Wrote} first real runs changed a file, {counts.Converted} passed --convert, {counts.Refused} refused (property 5 skipped); real exits "
            + string.Join(", ", counts.Exits.Select(e => $"{e.Key}: {e.Value}")));
        foreach (var (name, n) in counts.Known)
            output.WriteLine($"  {n} x {name}");
        var reports = firsts.Values.Select(f => MachineReport(ws, f.Run, f.First)).ToList();
        Assert.True(all.Count == 0, $"{all.Count} unexplained violations on the machine, {firsts.Count} kinds:\n"
            + string.Join("\n", all.Take(200)) + "\n\n" + string.Join("\n\n", reports));
    }

    /// <summary>A machine failure's run, shrunk while the machine still shows a violation of that property and code (GLM M1).</summary>
    private static string MachineReport(HarnessWorkspace ws, GenRun run, Violation first)
    {
        var shrunk = GenShrinker.Shrink(run, c => OnTheMachine(ws, c).Any(v => v.Property == first.Property && v.Code == first.Code));
        return $"property {first.Property} [{first.Code}] on the machine, {run.Label} (seed {run.Seed}): {first}\nshrunk:\n{shrunk.Describe()}"
            + "--- violations on the shrunk run ---\n" + string.Join("\n", OnTheMachine(ws, shrunk).Where(v => v.Property == first.Property));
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
        // The choice on a machine's command line: its own full locations and its own IDs (an ID hashes the file's real path,
        // so each machine has its own), by the suggestion's place in its dry run's report.
        string[] ConvertOn(ScanFixture fx, JsonElement? report)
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
                    args.AddRange(["--convert", fx.Root + location[ws.Root.Length..]]);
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
        var convert = ConvertOn(f, report);
        var text = Dry(false, json: false, convert);
        var textV = Dry(true, json: false, convert);
        var json = Dry(false, json: true, convert);
        var jsonV = Dry(true, json: true, convert);
        // The -v header case (OwnerDecided, B6c row 11) is the same case here: a header left with no lines is dropped first.
        var stripped = Properties.WithoutExplanations(textV.Out);
        if (stripped != text.Out && Properties.WithoutEmptyHeaders(stripped) != text.Out)
            violations.Add(new Violation(7, "text", "machine dry text", "stdout with -v, its why and silenced lines removed, isn't stdout without -v:\n"
                + Properties.Diff(stripped, text.Out)));
        if (Properties.JsonWithoutExplanations(jsonV.Out) != Properties.JsonWithoutExplanations(json.Out))
            violations.Add(new Violation(7, "json", "machine dry json", "--json with -v, why and silenced removed, isn't --json without -v"));
        foreach (var (a, b, what) in new[] { (textV, text, "text"), (jsonV, json, "json") })
            if (WithoutBanner(a.Err) != WithoutBanner(b.Err) || a.Exit != b.Exit)
                violations.Add(new Violation(7, "stderr", "machine dry " + what, $"stderr or exit differs with -v (exit {a.Exit} and {b.Exit}):\n" + Properties.Diff(WithoutBanner(a.Err), WithoutBanner(b.Err))));

        // The real run (-v, text or --json by the seed), then property 5's second run over its output. The same real run
        // without -v on a twin machine (planted the same way): property 7's stderr and exit (MiMo M4), and property 1.
        var realJson = run.Seed % 2 == 0;
        string[] realArgs = [.. realJson ? ["--json"] : Array.Empty<string>(), .. convert, .. paths];
        (int Exit, string Out, string Err) quiet;
        using (var g = new ScanFixture())
        {
            HarnessMachine.Plant(g, run);
            HarnessMachine.Write(g, run);
            g.Machine.Verbose = false;
            JsonElement? twinReport = null;
            try
            {
                twinReport = JsonDocument.Parse(g.Run([.. new[] { "--dry-run", "--json" }, .. paths]).Out).RootElement.Clone();
            }
            catch (JsonException)
            {
                // A refusal prints no report: no IDs to choose.
            }
            quiet = g.Run([.. realJson ? ["--json"] : Array.Empty<string>(), .. ConvertOn(g, twinReport), .. paths]);
            quiet = (quiet.Exit, quiet.Out.Replace(g.Root, "<root>", StringComparison.Ordinal), quiet.Err.Replace(g.Root, "<root>", StringComparison.Ordinal));
        }
        f.Machine.Verbose = true;
        var before = Snapshot(f.Root, ".git");
        var real = f.Run(realArgs);
        outputs.Add(("machine real " + (realJson ? "json -v" : "text -v"), real.Out));
        outputs.Add(("machine real stderr -v", real.Err));
        outputs.Add(("machine real " + (realJson ? "json" : "text"), quiet.Out));
        outputs.Add(("machine real stderr", quiet.Err));
        // Property 1's known cases (decided exceptions) recognise theirs here too.
        foreach (var v in Properties.NeverBurn(r, outputs))
        {
            if (Known(v, r) is not { } known)
                violations.Add(v);
            else if (counts is not null)
                counts.Known[$"[{known.Tag}] {known.Name}"] = counts.Known.GetValueOrDefault($"[{known.Tag}] {known.Name}") + 1;
        }
        var realErr = WithoutBanner(real.Err.Replace(f.Root, "<root>", StringComparison.Ordinal));
        if (realErr != WithoutBanner(quiet.Err) || real.Exit != quiet.Exit)
            violations.Add(new Violation(7, "stderr", "machine real", $"a real run's stderr or exit differs with -v (exit {real.Exit} and {quiet.Exit}):\n"
                + Properties.Diff(realErr, WithoutBanner(quiet.Err))));
        if (counts is not null)
            counts.Exits[real.Exit] = counts.Exits.GetValueOrDefault(real.Exit) + 1;
        // A refused first run (exit 1) wrote nothing: a second run would be the first effective one (GLM I4).
        if (real.Exit == 1)
        {
            if (counts is not null)
                counts.Refused++;
            return violations;
        }
        var files = Snapshot(f.Root, ".git");
        var records = Snapshot(f.Machine.RecordsDir);
        if (counts is not null)
        {
            counts.Wrote += before.Any(b => !files.TryGetValue(b.Key, out var a) || !a.AsSpan().SequenceEqual(b.Value)) ? 1 : 0;
            counts.Converted += convert.Length > 0 ? 1 : 0;
        }
        f.Machine.Verbose = false;
        var again = f.Run([.. paths]);
        var filesAfter = Snapshot(f.Root, ".git");
        var recordsAfter = Snapshot(f.Machine.RecordsDir);
        // A changed file by its path under the root, with its texts; a changed record by its secret's name (review R2-I2: a
        // decided case checks it is the file or record it describes).
        // A record's name, read from the record itself (100k rerun: a second run may make a name the first run's items don't
        // hold, such as name-2 or the name a reused value's key path makes); null when it doesn't decode.
        string? RecordName(byte[]? bytes)
        {
            if (bytes is null)
                return null;
            try
            {
                return TswapCore.Keyring.SecretRecordCodec.Decode(bytes, f.VaultKey).Name;
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                return null;
            }
        }
        foreach (var (name, bytes) in files.Concat(records))
        {
            var after = filesAfter.GetValueOrDefault(name) ?? recordsAfter.GetValueOrDefault(name);
            if (after is not null && after.AsSpan().SequenceEqual(bytes))
                continue;
            var isFile = files.ContainsKey(name);
            var file = Path.GetFileName(name);
            violations.Add(new Violation(5, "changed", isFile ? Path.GetRelativePath(f.Root, name) : file,
                $"the second real run (exit {again.Exit}) changed {(after is null ? "(removed)" : "its bytes")}")
            {
                Value = isFile ? null : RecordName(after ?? bytes),
                Before = isFile ? Encoding.UTF8.GetString(bytes) : null,
                After = isFile && after is not null ? Encoding.UTF8.GetString(after) : null,
            });
        }
        foreach (var name in filesAfter.Keys.Concat(recordsAfter.Keys).Where(n => !files.ContainsKey(n) && !records.ContainsKey(n)))
        {
            var isFile = filesAfter.ContainsKey(name);
            violations.Add(new Violation(5, "added", isFile ? Path.GetRelativePath(f.Root, name) : Path.GetFileName(name), $"the second real run (exit {again.Exit}) wrote a new file")
            {
                Value = isFile ? null : RecordName(recordsAfter[name]),
                After = isFile ? Encoding.UTF8.GetString(filesAfter[name]) : null,
            });
        }
        // Property 5's known cases (decided exceptions) recognise theirs.
        foreach (var v in violations.Where(v => v.Property == 5).ToList())
            if (Known(v, r) is { } known)
            {
                violations.Remove(v);
                if (counts is not null)
                    counts.Known[$"[{known.Tag}] {known.Name}"] = counts.Known.GetValueOrDefault($"[{known.Tag}] {known.Name}") + 1;
            }
        return violations;
    }

    /// <summary>What the machine runs did, printed so a vacuous run shows.</summary>
    internal sealed class MachineCounts
    {
        public SortedDictionary<int, int> Exits { get; } = [];
        public int Wrote { get; set; }
        public int Converted { get; set; }
        public int Refused { get; set; }
        public SortedDictionary<string, int> Known { get; } = new(StringComparer.Ordinal);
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

    /// <summary>Final review GLM M7: every known case carries its mark in the data, decided (brief B6c item 5 left no quirk).</summary>
    [Fact]
    public void EveryKnownCase_IsMarkedDecided()
    {
        Assert.All(Properties.Decided, k => Assert.Equal(KnownTags.Decided, k.Tag));
        // Brief B6c (#580), item 5: the owner's decided entries keep the shrunk run they were found with.
        Assert.All(OwnerDecided.Cases, k => Assert.False(string.IsNullOrEmpty(k.Example), k.Name + " has no shrunk run"));
        Assert.All(OwnerDecided.Cases, k => Assert.Contains("; decided by the owner 2026-12-23 (B6c row ", k.Source, StringComparison.Ordinal));
        Assert.All(Properties.DecidedRewrites, k => Assert.Equal(KnownTags.Decided, k.Tag));
        Assert.All(Properties.DecidedRewrites, k => Assert.False(string.IsNullOrEmpty(k.Example), k.Name + " has no shrunk run"));
        Assert.All(Properties.DecidedRewrites, k => Assert.Contains("; decided by the owner 2026-12-23 (B6c row ", k.Source, StringComparison.Ordinal));
    }
}
