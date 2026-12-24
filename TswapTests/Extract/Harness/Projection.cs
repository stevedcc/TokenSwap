using System.Text;
using System.Text.Json.Nodes;
using TswapCli.Commands;
using TswapCore.Extract;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 2: the projection two pipelines are compared on. One line per thing, keyed by where it is:
/// <list type="bullet">
/// <item>every judged location (keys and comments included; an embedded block's member by its index; a location is the
/// file, document, key path and duplicate ordinal, a comment its line and column): hits, row, silencer, capability-URL
/// cause, cell, action, reason, the Setting flag and the stored outcome; a comment its suspicious flag and match spans;</item>
/// <item>the silenced values (location, hits, row, silencer); which of the run's texts the output redacts;</item>
/// <item>the items with their fields (source, ordinal, action, reason, previous, burned, held, chosen, decoded, set aside,
/// reused), <c>elsewhere</c> items and suggestions by location; each file's read; the exit code by
/// <see cref="ExtractCommand.ExitCode"/>; or the refusal.</item>
/// </list>
/// Not in it: names, suggestion IDs, <c>why</c>/<c>silenced</c> text, the order of output lines. <see cref="ByModel"/> holds
/// the same facts by the generator's model id, for the metamorphic checks (which pair scalars across rewrites).
/// </summary>
internal sealed class Projection
{
    public SortedDictionary<string, string> Lines { get; } = new(StringComparer.Ordinal);

    /// <summary>Each model id's facts: its judgement(s) and its items (no location, so a rewrite that moves it compares).</summary>
    public SortedDictionary<int, List<string>> ByModel { get; } = [];

    /// <summary>The ids of comments (model ids) in <see cref="ByModel"/>.</summary>
    public HashSet<int> Comments { get; } = [];

    /// <summary>
    /// Brief B6b-2 (#580): the scalar behind each judged, item and suggestion line, by the line's key. A side channel for the
    /// failure report's deciding rows: never compared, never printed with the lines.
    /// </summary>
    public Dictionary<string, ScannedScalar> ScalarOf { get; } = new(StringComparer.Ordinal);

    public override string ToString() => string.Join("\n", Lines.Select(kv => kv.Key + " => " + kv.Value));

    private void Add(string key, string value, ScannedScalar? scalar = null)
    {
        var k = key;
        for (var n = 2; Lines.ContainsKey(k); n++)
            k = key + " ~" + n;
        Lines[k] = value;
        if (scalar is not null)
            ScalarOf[k] = scalar;
    }

    private void Model(int? id, string fact)
    {
        if (id is not { } i)
            return;
        if (!ByModel.TryGetValue(i, out var list))
            ByModel[i] = list = [];
        list.Add(fact);
    }

    public static string Judged(Judgement j) =>
        $"hits={j.Hits} row={j.Row} cell={j.Cell} action={j.Action} reason={j.Reason ?? "-"} cause={j.CapabilityUrlCause} " +
        $"silencer={j.Silencer ?? "-"} setting={j.Action is ItemAction.Setting} stored-outcome=" + (j.StoredOutcome is { } so ? "(" + Judged(so) + ")" : "-");

    private static string Where(string file, int document, KeyPath path, bool key, int duplicate) =>
        $"{file}|d{document}|{KeyPathText.Canonical(path)}{(key ? ".[key]" : "")}|#{duplicate}";

    private static string ItemText(ExtractItem i) =>
        $"{i.Source} {i.Action} {i.Reason ?? "-"} cell={i.Judgement.Cell} hits={i.Judgement.Hits} row={i.Judgement.Row} " +
        $"cause={i.Judgement.CapabilityUrlCause} stored={i.Stored} previous={i.Previous} burned={i.Burned} held={i.HeldRepeat} " +
        $"chosen={i.ChosenByConvert} decoded={i.Decoded} set-aside={i.SetAsideOn is not null} reused={i.Reused ?? "-"} too-long={i.TooLong}";

    public static Projection Of(PipelineOutcome outcome, Materialised m)
    {
        var p = new Projection();
        if (outcome.Result is not { } result)
        {
            p.Add("refusal", outcome.Refusal ?? "");
            return p;
        }
        GenRendered? Rendered(InputEntry entry) => m.Files.TryGetValue(entry.FullPath, out var f) ? f.Rendered : null;
        foreach (var file in outcome.Judged)
        {
            var display = file.Entry.DisplayPath;
            var rendered = Rendered(file.Entry);
            var member = 0;
            string? block = null;
            int? blockId = null;
            foreach (var j in file.Scalars)
            {
                var s = j.Scalar;
                if (j.MemberOnly)
                {
                    p.Add($"judged {block}|m{member}", Projection.Judged(j.Judgement), s);
                    p.Model(blockId, $"member {member}: {Projection.Judged(j.Judgement)}");
                    member++;
                    continue;
                }
                var where = Where(display, s.Document, s.Path, s.IsKey, j.Duplicate);
                // 100k review: whether the F pass found it a pure repeat (not stored before its F hit; F's one pass gives
                // such a value's copies no F), which its final judgement doesn't show.
                var text = Projection.Judged(j.Judgement) + (s.IsKey ? "" : $" pure-repeat={j.PureRepeat}");
                p.Add("judged " + where, text, s);
                var id = rendered?.IdAt(s.Start, comment: false);
                p.Model(id, (s.IsKey ? "key " : "value ") + text);
                (block, blockId, member) = (where, id, 0);
            }
            foreach (var (comment, judged) in file.Comments)
            {
                var text = $"suspicious={judged.Suspicious} spans=[{string.Join(" ", judged.Matches.Select(x => $"{x.Start}-{x.End}"))}]";
                p.Add($"comment {display}|L{comment.Line}:{comment.Column}", text);
                if (rendered?.IdAt(comment.Start, comment: true) is { } cid)
                {
                    p.Model(cid, "comment " + text);
                    p.Comments.Add(cid);
                }
            }
        }
        foreach (var i in result.Items)
        {
            var display = i.File.DisplayPath.Text;
            var where = i.Source is ItemSource.Comment ? $"{display}|L{i.Line}:{i.Column}"
                : i.Scalar is null ? $"{display}|{KeyPathText.Canonical(i.Path)}|L{i.Line}:{i.Column}"
                : Where(display, i.Document, i.Path, i.Source is ItemSource.Key, i.Duplicate);
            var text = ItemText(i);
            p.Add($"item {where} {(i.Reason is ItemReasons.Elsewhere ? "elsewhere" : "own")}", text, i.Scalar);
            var rendered = Rendered(i.File.Entry);
            if (i.Scalar is { } sc)
                p.Model(rendered?.IdAt(sc.Start, comment: false), "item " + text);
            else if (i.Source is ItemSource.Comment && i.File.Entry.Result?.Comments.FirstOrDefault(c => c.Line == i.Line && c.Column == i.Column) is { } c)
                p.Model(rendered?.IdAt(c.Start, comment: true), "item " + text);
        }
        foreach (var x in result.Suggestions)
        {
            var i = x.Item;
            var text = $"suggestion {x.Shape} rule={x.Rule ?? "-"} note={x.RuleNote ?? "-"}";
            p.Add($"suggestion {Where(i.File.DisplayPath.Text, i.Document, i.Path, false, i.Duplicate)}", text, i.Scalar);
            if (i.Scalar is { } sc)
                p.Model(Rendered(i.File.Entry)?.IdAt(sc.Start, comment: false), text);
        }
        foreach (var x in result.Silenced)
            p.Add($"silenced {x.File.DisplayPath.Text}|L{x.Line}:{x.Column}|d{x.Document}|#{x.Duplicate}",
                $"hits={x.Why.Hits} row={x.Why.Row} silencer={x.Why.Silencer ?? "-"}");
        foreach (var f in result.Files)
            p.Add($"file {f.DisplayPath.Text}", $"read={f.Read} reason={f.Entry.Reason ?? f.Entry.Result?.Failure?.Reason ?? "-"}");
        foreach (var text in m.Run.Texts().Concat(m.Run.Vault.SelectMany(v => v.Kind is GenVaultKind.Previous or GenVaultKind.SetAside ? new[] { v.Value, v.Other } : [v.Value]))
                     .Distinct(StringComparer.Ordinal))
            p.Add($"redaction [{text}]", result.Redaction.Matches(text).ToString());
        p.Add("exit", ExtractCommand.ExitCode(result).ToString());
        return p;
    }

    /// <summary>The lines that differ (missing on one side counts), as "key: left | right"; empty when equal.</summary>
    public static List<string> Diff(Projection a, Projection b) =>
        [.. DiffKeys(a, b).Select(k => $"{k}: {a.Lines.GetValueOrDefault(k) ?? "(none)"} | {b.Lines.GetValueOrDefault(k) ?? "(none)"}")];

    /// <summary>The keys of the lines that differ, in <see cref="Diff"/>'s order.</summary>
    public static List<string> DiffKeys(Projection a, Projection b) =>
        [.. a.Lines.Keys.Union(b.Lines.Keys).Order(StringComparer.Ordinal).Where(k => a.Lines.GetValueOrDefault(k) != b.Lines.GetValueOrDefault(k))];

    /// <summary>The rendered <c>--json</c> (verbose) with every <c>why</c> and <c>silenced</c> removed, or the refusal.</summary>
    public static string Json(PipelineOutcome outcome)
    {
        if (outcome.Result is not { } result)
            return "refused: " + outcome.Refusal;
        var node = JsonNode.Parse(string.Join("\n", ExtractCommand.RenderForTests(result, json: true, real: false, verbose: true)))!;
        Strip(node);
        return node.ToJsonString();
    }

    /// <summary>Removes every <c>why</c> and <c>silenced</c> property, at any depth.</summary>
    internal static void Strip(JsonNode? node)
    {
        switch (node)
        {
            case JsonObject o:
                o.Remove("why");
                o.Remove("silenced");
                foreach (var (_, child) in o.ToList())
                    Strip(child);
                break;
            case JsonArray a:
                foreach (var child in a)
                    Strip(child);
                break;
        }
    }
}

/// <summary>
/// Brief B6a (#580), item 2: the differential harness. Each run is scanned by two pipelines against the same simulated
/// vault, and their projections compared (and, on every <see cref="JsonEvery"/>-th run, the rendered <c>--json</c> without
/// <c>why</c> and <c>silenced</c>). The first failing run is shrunk, and the failure names the seed, the shrunk run, the
/// differing locations and both sides' projection.
/// </summary>
internal static class Differential
{
    public const int JsonEvery = 10;

    /// <summary>The differences between two pipelines on one run (empty when none).</summary>
    public static List<string> Check(IDecisionPipeline a, IDecisionPipeline b, HarnessWorkspace ws, GenRun run, bool json,
        out (Projection A, Projection B)? projections)
    {
        var m = ws.Write(run);
        using var vault = new SimVault(run.Vault);
        var oa = HarnessRunner.Scan(a, ws, m, vault);
        var ob = HarnessRunner.Scan(b, ws, m, vault);
        var (pa, pb) = (Projection.Of(oa, m), Projection.Of(ob, m));
        projections = (pa, pb);
        var diff = Projection.Diff(pa, pb);
        if (json && diff.Count == 0 && Projection.Json(oa) is var ja && Projection.Json(ob) is var jb && ja != jb)
            diff.Add($"--json differs:\n{a.Name}: {ja}\n{b.Name}: {jb}");
        return diff;
    }

    /// <summary>
    /// Checks every run; at the first failure, shrinks it and returns the report (null when every run passes). Brief B6c
    /// (#580): with <paramref name="eachDiffering"/>, the check goes on past the first failure to the end of the corpus and
    /// hands each differing run, unshrunk, to it with its differing locations (<see cref="Located"/>); the report is still
    /// the first one's.
    /// </summary>
    public static string? Corpus(IDecisionPipeline a, IDecisionPipeline b, IEnumerable<GenRun> runs, out int checkedRuns,
        Action<GenRun, List<string>>? eachDiffering = null)
    {
        using var ws = new HarnessWorkspace();
        checkedRuns = 0;
        (GenRun Run, bool Json)? first = null;
        foreach (var run in runs)
        {
            var json = checkedRuns++ % JsonEvery == 0;
            if (Check(a, b, ws, run, json, out _).Count == 0)
                continue;
            if (eachDiffering is null)
                return Report(a, b, ws, run, json);
            eachDiffering(run, Located(a, b, ws, run, json, out _));
            first ??= (run, json);
        }
        return first is { } f ? Report(a, b, ws, f.Run, f.Json) : null;
    }

    /// <summary>The failure report of a differing run: shrunk, its differing locations and both sides' projection.</summary>
    private static string Report(IDecisionPipeline a, IDecisionPipeline b, HarnessWorkspace ws, GenRun run, bool json)
    {
        var shrunk = GenShrinker.Shrink(run, r => Check(a, b, ws, r, json, out _).Count > 0);
        var located = Located(a, b, ws, shrunk, json, out var projections);
        var report = new StringBuilder();
        report.Append($"{a.Name} and {b.Name} differ on {run.Label} (seed {run.Seed}); shrunk:\n").Append(shrunk.Describe());
        report.Append("--- differing locations ---\n");
        foreach (var line in located)
            report.Append(line).Append('\n');
        report.Append($"--- {a.Name}'s projection ---\n").Append(projections!.Value.A).Append('\n');
        report.Append($"--- {b.Name}'s projection ---\n").Append(projections.Value.B).Append('\n');
        return report.ToString();
    }

    /// <summary>
    /// Brief B6b-2 (#580): <see cref="Check"/>'s differing lines on one run, each followed, when the line is about a scalar
    /// <paramref name="a"/> decided, by a line of its own naming <paramref name="a"/>'s deciding rows (through the test seam;
    /// the frozen side records none). The failure report's "differing locations" section.
    /// </summary>
    public static List<string> Located(IDecisionPipeline a, IDecisionPipeline b, HarnessWorkspace ws, GenRun run, bool json,
        out (Projection A, Projection B)? projections)
    {
        var decisions = new List<ScalarDecision>();
        List<string> diff;
        DecisionTable.DecidedForTests = decisions.Add;
        try
        {
            diff = Check(a, b, ws, run, json, out projections);
        }
        finally
        {
            DecisionTable.DecidedForTests = null;
        }
        var keys = Projection.DiffKeys(projections!.Value.A, projections.Value.B);
        var located = new List<string>();
        for (var i = 0; i < diff.Count; i++)
        {
            located.Add(diff[i]);
            if (i < keys.Count && DecidingRows(projections.Value.A, keys[i], decisions) is { } rows)
                located.Add($"    {a.Name}'s deciding rows: {rows}");
        }
        return located;
    }

    /// <summary>
    /// The deciding rows of the scalar behind line <paramref name="key"/> of <paramref name="p"/>: each recorded decision's
    /// cell row and override row, in the order they were made (null when the line has no scalar or no decision).
    /// </summary>
    private static string? DecidingRows(Projection p, string key, List<ScalarDecision> decisions)
    {
        if (!p.ScalarOf.TryGetValue(key, out var scalar))
            return null;
        var mine = decisions.Where(d => ReferenceEquals(d.Scalar, scalar)).Select(d => $"{d.Cell?.Id ?? "no cell"} {d.Override.Id}").ToList();
        return mine.Count == 0 ? null : string.Join("; then ", mine);
    }
}
