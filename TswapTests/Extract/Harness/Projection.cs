using System.Text;
using System.Text.Json.Nodes;
using SecretLocator;
using TswapCli.Commands;
using TswapCore.Extract;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 2: the projection two scans are compared on. One line per thing, keyed by where it is:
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

    public override string ToString() => string.Join("\n", Lines.Select(kv => kv.Key + " => " + kv.Value));

    private void Add(string key, string value)
    {
        var k = key;
        for (var n = 2; Lines.ContainsKey(k); n++)
            k = key + " ~" + n;
        Lines[k] = value;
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
                    p.Add($"judged {block}|m{member}", Projection.Judged(j.Judgement));
                    p.Model(blockId, $"member {member}: {Projection.Judged(j.Judgement)}");
                    member++;
                    continue;
                }
                var where = Where(display, s.Document, s.Path, s.IsKey, j.Duplicate);
                // 100k review: whether the F pass found it a pure repeat (not stored before its F hit; F's one pass gives
                // such a value's copies no F), which its final judgement doesn't show.
                var text = Projection.Judged(j.Judgement) + (s.IsKey ? "" : $" pure-repeat={j.PureRepeat}");
                p.Add("judged " + where, text);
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
            p.Add($"item {where} {(i.Reason is ItemReasons.Elsewhere ? "elsewhere" : "own")}", text);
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
            p.Add($"suggestion {Where(i.File.DisplayPath.Text, i.Document, i.Path, false, i.Duplicate)}", text);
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
        [.. a.Lines.Keys.Union(b.Lines.Keys).Order(StringComparer.Ordinal).Where(k => a.Lines.GetValueOrDefault(k) != b.Lines.GetValueOrDefault(k))
            .Select(k => $"{k}: {a.Lines.GetValueOrDefault(k) ?? "(none)"} | {b.Lines.GetValueOrDefault(k) ?? "(none)"}")];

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
