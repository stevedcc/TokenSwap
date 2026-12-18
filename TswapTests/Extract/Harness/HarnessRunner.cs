using System.Text;
using TswapCli;
using TswapCore;
using TswapCore.Extract;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 2's seam: "the decision path" behind one interface. A pipeline runs one scan and hands back the
/// scan's result and every read file's final judgements; B6a ships <see cref="TodayPipeline"/> (today's
/// <see cref="ExtractScan.Run"/>), B6b-1 the frozen test-only copy of today's path (<see cref="FrozenPipeline"/>), and B6b-2
/// plugs in the decision table beside it.
/// <para>
/// Today's decision path is: <c>Detection</c> (Judge, HitsOf, CellOf, Outcome, Chosen, JudgeKey, JudgeComments),
/// <c>KeyWords</c>, <c>Exclusions</c>, <c>SettingShapes</c> (IsSetting, Shape, the demotion's RevivingValue, NeverSuggest and the
/// suggestions), <c>CapabilityUrls.Judge</c>, <c>ShortValues</c>, <c>PlainScalarTypes</c>, <c>ValueShapes</c>' hit tests (V,
/// entropy), <c>ExtractScan</c>'s passes (JudgeFile, RuleF, DemoteSettings, Collect, the naming loop's held repeats and set-aside
/// rule, Silenced), <c>ExtractConversion</c>, <c>EnvEntries</c>, <c>ElsewhereScan</c>, <c>EmbeddedConfig</c> and the plan's style
/// trial (<c>ExtractPlan</c>'s trial fill: <c>MarkerFill</c>, <c>JsonMarkerFill</c>). Shared mechanics, not part of it: parsing
/// (<c>YamlScalarReader</c>, <c>JsonScalarReader</c>, <c>ExtractInputs</c>), the rules files (<c>DetectionRulesFile</c>), naming
/// (<c>ExtractNaming</c>, <c>SuggestionIds</c>), redaction (<c>OutputRedaction</c>, <c>SecretMatcher</c>), the vault's view, the
/// fields (<c>ExtractFields</c>, <c>AttachFields</c>), rendering (<c>ExtractCommand</c>'s report) and writing (<c>ExtractWrite</c>).
/// </para>
/// </summary>
internal interface IDecisionPipeline
{
    string Name { get; }

    /// <summary>One scan of <paramref name="request"/>; a refusal (a <see cref="TswapException"/>) is an outcome, not a failure.</summary>
    PipelineOutcome Run(ExtractRequest request);
}

/// <summary>A scan's outcome: its result and judgements, or its refusal's text; and the warnings it wrote (stderr).</summary>
internal sealed record PipelineOutcome(ExtractScanResult? Result, IReadOnlyList<ExtractScan.JudgedFile> Judged, string? Refusal,
    IReadOnlyList<string> Warnings)
{
    public override string ToString() => Refusal is null ? $"PipelineOutcome({Result})" : "PipelineOutcome(refused)";
}

/// <summary>Today's decision path: <see cref="ExtractScan.Run"/>, its judgements taken through <see cref="ExtractScan.JudgedForTests"/>.</summary>
internal sealed class TodayPipeline : IDecisionPipeline
{
    public static TodayPipeline Instance { get; } = new();

    public string Name => "today";

    public PipelineOutcome Run(ExtractRequest request)
    {
        var warnings = new List<string>();
        IReadOnlyList<ExtractScan.JudgedFile> judged = [];
        ExtractScan.JudgedForTests = files => judged = files;
        try
        {
            var result = ExtractScan.Run(request with { Warn = warnings.Add });
            result.Planned?.Dispose();
            return new PipelineOutcome(result, judged, null, warnings);
        }
        catch (TswapException ex)
        {
            return new PipelineOutcome(null, [], ex.Message, warnings);
        }
        finally
        {
            ExtractScan.JudgedForTests = null;
        }
    }
}

/// <summary>
/// Brief B6b-1 (#580), item 2: the frozen copy of today's decision path (<c>Frozen/</c>, FROZEN.md): its
/// <see cref="Frozen.ExtractScan.Run"/>, its judgements taken through its own <see cref="Frozen.ExtractScan.JudgedForTests"/>.
/// It hands back the live shared types, so <see cref="PipelineOutcome"/> and <see cref="Projection"/> are unchanged.
/// </summary>
internal sealed class FrozenPipeline : IDecisionPipeline
{
    public static FrozenPipeline Instance { get; } = new();

    public string Name => "frozen";

    public PipelineOutcome Run(ExtractRequest request)
    {
        var warnings = new List<string>();
        IReadOnlyList<ExtractScan.JudgedFile> judged = [];
        Frozen.ExtractScan.JudgedForTests = files => judged = files;
        try
        {
            var result = Frozen.ExtractScan.Run(request with { Warn = warnings.Add });
            result.Planned?.Dispose();
            return new PipelineOutcome(result, judged, null, warnings);
        }
        catch (TswapException ex)
        {
            return new PipelineOutcome(null, [], ex.Message, warnings);
        }
        finally
        {
            Frozen.ExtractScan.JudgedForTests = null;
        }
    }
}

/// <summary>A run written to disk: each file's model and rendering by its full path, and the paths in run order.</summary>
internal sealed record Materialised(GenRun Run, IReadOnlyList<string> Paths, IReadOnlyDictionary<string, (GenFile File, GenRendered Rendered)> Files)
{
    public override string ToString() => $"Materialised({Paths.Count} files)";
}

/// <summary>
/// One folder the harness writes runs into (a work tree: it holds <c>.git</c>), reused run after run: every file of the
/// last run is removed first. Disposed at the end of a test.
/// </summary>
internal sealed class HarnessWorkspace : IDisposable
{
    public string Root { get; }

    private readonly List<string> _written = [];

    public HarnessWorkspace()
    {
        Root = ExtractFileFacts.Instance.RealPath(Directory.CreateTempSubdirectory("tswap-gen-").FullName)!;
        Directory.CreateDirectory(Path.Combine(Root, ".git"));
    }

    public Materialised Write(GenRun run)
    {
        foreach (var path in _written)
            File.Delete(path);
        _written.Clear();
        var tswap = Path.Combine(Root, ".tswap");
        if (Directory.Exists(tswap))
            Directory.Delete(tswap, true);
        var files = new Dictionary<string, (GenFile, GenRendered)>(StringComparer.Ordinal);
        var paths = new List<string>();
        foreach (var file in run.Files)
        {
            var path = Path.Combine(Root, file.Name.Replace('/', Path.DirectorySeparatorChar));
            if (files.ContainsKey(path))
                continue;
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var rendered = GenRender.Render(file);
            File.WriteAllBytes(path, new UTF8Encoding(false).GetBytes(rendered.Text));
            _written.Add(path);
            files[path] = (file, rendered);
            paths.Add(path);
        }
        if (run.RepositoryWords is { } words)
        {
            Directory.CreateDirectory(tswap);
            File.WriteAllText(Path.Combine(tswap, "detection.json"), "{\"key_words\": [" + string.Join(", ", words.Select(w => "\"" + w + "\"")) + "]}");
        }
        return new Materialised(run, paths, files);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(Root, true);
        }
        catch (IOException)
        {
            // Best effort: a temp folder.
        }
    }
}

/// <summary>Brief B6a (#580): runs a pipeline over a written run: the rules seams, the vault, the --convert choice.</summary>
internal static class HarnessRunner
{
    /// <summary>The options of one scan.</summary>
    internal sealed record ScanOptions(bool Real = false, bool Explain = true)
    {
        public override string ToString() => $"ScanOptions(real {Real}, explain {Explain})";
    }

    /// <summary>
    /// Scans <paramref name="m"/> with <paramref name="pipeline"/> against <paramref name="vault"/>, the run's --convert choice
    /// resolved by the same pipeline's own first dry run (IDs) or its first scan's scalars (locations).
    /// </summary>
    public static PipelineOutcome Scan(IDecisionPipeline pipeline, HarnessWorkspace ws, Materialised m, IExtractVault vault, ScanOptions? options = null)
    {
        options ??= new ScanOptions();
        var fs = new FakeRulesFileSystem();
        if (m.Run.Operator is { IsEmpty: false } rules)
            fs.WithFile(rules.Json());
        using var _ = new RulesSeams(RulesSeams.Fake(fs), FakeNamespaceCalls.Proved());
        var request = new ExtractRequest(m.Paths, ws.Root, null, ExtractFileFacts.Instance, _ => { })
        {
            Vault = vault, RealRun = options.Real, Explain = options.Explain,
        };
        if (m.Run.Convert.Kind is not GenConvertKind.None)
        {
            if (Choice(pipeline, request, m) is not { } convert)
                return pipeline.Run(request);
            request = request with { Convert = convert };
        }
        return pipeline.Run(request);
    }

    /// <summary>
    /// The run's --convert choice as today's pipeline resolves it on <paramref name="m"/> against <paramref name="vault"/>
    /// (for the machine runs, which pass it on the command line), with the dry scan's suggestion IDs in report order.
    /// </summary>
    public static (ConvertRequest? Choice, IReadOnlyList<string> Ids) ChoiceOf(HarnessWorkspace ws, Materialised m, IExtractVault vault)
    {
        var fs = new FakeRulesFileSystem();
        if (m.Run.Operator is { IsEmpty: false } rules)
            fs.WithFile(rules.Json());
        using var _ = new RulesSeams(RulesSeams.Fake(fs), FakeNamespaceCalls.Proved());
        var request = new ExtractRequest(m.Paths, ws.Root, null, ExtractFileFacts.Instance, _ => { }) { Vault = vault };
        var dry = TodayPipeline.Instance.Run(request);
        var ids = dry.Result?.Suggestions.Select(s => s.Id).ToList() ?? [];
        return (m.Run.Convert.Kind is GenConvertKind.None ? null : Choice(TodayPipeline.Instance, request, m), ids);
    }

    /// <summary>The model id of an item's scalar (null for an item without one, or a file the run didn't write).</summary>
    public static int? ModelIdOf(Materialised m, ExtractItem item) =>
        item.Scalar is { } s && m.Files.TryGetValue(item.File.Entry.FullPath, out var f) ? f.Rendered.IdAt(s.Start, comment: false) : null;

    /// <summary>The run's choice as a <see cref="ConvertRequest"/>, or null when it names nothing (no suggestion, no location).</summary>
    private static ConvertRequest? Choice(IDecisionPipeline pipeline, ExtractRequest request, Materialised m)
    {
        var convert = m.Run.Convert;
        if (convert.Kind is GenConvertKind.All)
            return new ConvertRequest(true, []);
        var first = pipeline.Run(request with { RealRun = false, Explain = false });
        if (first.Result is not { } result)
            return null;
        if (convert.Kind is GenConvertKind.Ids)
        {
            if (result.Suggestions.Count == 0)
                return null;
            var ids = convert.Suggested is { } pinned
                ? result.Suggestions.Where(x => ModelIdOf(m, x.Item) is { } id && pinned.Contains(id)).Select(x => x.Id).ToList()
                : convert.Picks.Select(p => result.Suggestions[p % result.Suggestions.Count].Id).Distinct().ToList();
            if (ids.Count == 0)
                return null;
            return new ConvertRequest(false, [.. ids.Select((id, k) => new ConvertTarget(k + 1, id, null))]);
        }
        var targets = new List<ConvertTarget>();
        foreach (var file in first.Judged)
        {
            if (!m.Files.TryGetValue(file.Entry.FullPath, out var model) || file.Entry.RealPath is not { } real)
                continue;
            foreach (var j in file.Scalars.Where(j => !j.MemberOnly && !j.Scalar.IsKey))
            {
                if (model.Rendered.IdAt(j.Scalar.Start, comment: false) is not { } id || !convert.Scalars.Contains(id))
                    continue;
                if (AttachEntry.Print(real, j.Scalar.Path, j.Scalar.Document, j.Duplicate) is { } location)
                    targets.Add(new ConvertTarget(targets.Count + 1, null, location));
            }
        }
        return targets.Count == 0 ? null : new ConvertRequest(false, targets);
    }
}
