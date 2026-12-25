using System.Text.Json;
using System.Text.Json.Nodes;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using TswapCore.Fingerprints;

namespace TswapTests.Extract.Harness;

/// <summary>
/// One property's violation on one run: the property (1 to 7), a short code of what broke, where (a location, an output),
/// and what was seen. The other fields let a decided exception's predicate recognise it.
/// </summary>
internal sealed record Violation(int Property, string Code, string Where, string What)
{
    public string? Value { get; init; }
    public ScannedScalar? Scalar { get; init; }
    public ExtractScan.ScalarJudgement? Judged { get; init; }
    public IReadOnlyList<ExtractItem> Items { get; init; } = [];
    public InputEntry? Entry { get; init; }

    /// <summary>For property 1: the output's label (<c>dry text -v</c>, <c>real json</c>, <c>stderr</c>, ...).</summary>
    public string? Output { get; init; }

    /// <summary>For property 1: the form found printed (the value, a redaction form, or a sentinel window).</summary>
    public string? Form { get; init; }

    /// <summary>For property 1: the whole output the form was found in (review R2-I1: a known case looks at where it is printed).</summary>
    public string? OutputText { get; init; }

    /// <summary>For property 2: the text holding the copy (the scalar's value or the comment's text).</summary>
    public string? Holder { get; init; }

    /// <summary>For property 4: the outcome before and after the vault entry was added.</summary>
    public string? Before { get; init; }
    public string? After { get; init; }

    public override string ToString() => $"property {Property} [{Code}] at {Where}: {What}";
}

/// <summary>A decided exception: a named predicate over a violation, with its source.</summary>
internal sealed record KnownCase(string Name, int Property, string Source, Func<Violation, PropertyRun, bool> Matches)
{
    /// <summary>For a case B6a found and the owner decided (B6c): the shrunk run it was found with (inert values).</summary>
    public string? Example { get; init; }

    /// <summary><see cref="KnownTags.Decided"/>: a brief or the owner decided it (B6c item 5 left no undecided case).</summary>
    public string Tag { get; init; } = KnownTags.Decided;

    public override string ToString() => $"[{Tag}] {Name} (property {Property}; {Source})";
}

/// <summary>The marks a known case carries in the data (final review GLM M7).</summary>
internal static class KnownTags
{
    public const string Decided = "decided";
}

/// <summary>
/// Brief B6a (#580), item 3: one generated run scanned for the properties: a dry scan with <c>-v</c> (its judgements, items,
/// silenced values), the same without <c>-v</c>, and a real run's scan (its first rendering), each rendered in text and
/// <c>--json</c>, with and without <c>-v</c>, and the warnings each wrote (stderr).
/// </summary>
internal sealed class PropertyRun
{
    public required GenRun Run { get; init; }
    public required Materialised Files { get; init; }
    public required SimVault Vault { get; init; }
    public required PipelineOutcome Dry { get; init; }
    public required PipelineOutcome Quiet { get; init; }
    public required PipelineOutcome Real { get; init; }

    /// <summary>Every output, by label: stdout's renderings and stderr's warnings.</summary>
    public required IReadOnlyList<(string Label, string Text)> Outputs { get; init; }

    public static PropertyRun Make(HarnessWorkspace ws, GenRun run, SimVault vault)
    {
        var m = ws.Write(run);
        var dry = HarnessRunner.Scan(TodayPipeline.Instance, ws, m, vault, new HarnessRunner.ScanOptions(Real: false, Explain: true));
        var quiet = HarnessRunner.Scan(TodayPipeline.Instance, ws, m, vault, new HarnessRunner.ScanOptions(Real: false, Explain: false));
        var real = HarnessRunner.Scan(TodayPipeline.Instance, ws, m, vault, new HarnessRunner.ScanOptions(Real: true, Explain: true));
        var outputs = new List<(string, string)>();
        void Render(string label, PipelineOutcome o, bool isReal, bool verbose)
        {
            if (o.Result is { } r)
            {
                outputs.Add(($"{label} text{(verbose ? " -v" : "")}", string.Join("\n", ExtractCommand.RenderForTests(r, json: false, isReal, verbose))));
                outputs.Add(($"{label} json{(verbose ? " -v" : "")}", string.Join("\n", ExtractCommand.RenderForTests(r, json: true, isReal, verbose))));
            }
            else if (!(isReal && !verbose))
            {
                outputs.Add(($"{label} refusal{(verbose ? " -v" : "")}", o.Refusal ?? ""));
            }
            if (!(isReal && !verbose))
                outputs.Add(($"{label} stderr{(verbose ? " -v" : "")}", string.Join("\n", o.Warnings)));
        }
        Render("dry", dry, false, true);
        Render("dry", quiet, false, false);
        Render("real", real, true, true);
        Render("real", real, true, false);
        return new PropertyRun { Run = run, Files = m, Vault = vault, Dry = dry, Quiet = quiet, Real = real, Outputs = outputs };
    }

    /// <summary>The dry scan's items at a raw scalar (by reference, or a split env entry by its span) or at a comment.</summary>
    public IEnumerable<ExtractItem> ItemsAt(InputEntry entry, int start, int end, ScannedComment? comment = null) =>
        Dry.Result!.Items.Where(i => i.File.Entry == entry && (comment is not null
            ? i.Source is ItemSource.Comment && i.Line == comment.Line && i.Column == comment.Column
            : i.Scalar is { } s && s.Start < Math.Max(end, start + 1) && start < Math.Max(s.End, s.Start + 1)));
}

/// <summary>
/// Brief B6a (#580), item 3: the owner's goals as properties over generated runs. Each check returns every violation; the
/// decided exceptions (written here by name, with the brief and decision that made them, and the owner's in
/// <see cref="OwnerDecided"/>) recognise theirs; any other fails the test.
/// </summary>
internal static class Properties
{
    // ------------------------------------------------------------------ the decided exceptions

    /// <summary>The decided exceptions, by property: each names its rule and the brief and decision that made it.</summary>
    public static readonly IReadOnlyList<KnownCase> Decided =
    [
        new("value-exclusion row: entropy and Kubernetes cells are silent", 3,
            "T72b D6 (docs/briefs/t72b-extract-detect.md:324-334); Exclusions.IsValueExclusion's whole domain",
            (v, _) => v.Code is "silent-shape" && v.Scalar is { } s && Exclusions.IsValueExclusion(s, ExtractRules.BuiltIn.References)
                && (v.Judged!.Judgement.Hits & (RuleHits.V | RuleHits.CapabilityUrl | RuleHits.CapabilityWord)) == 0
                && (HitsOf(v.Judged) & (RuleHits.V | RuleHits.CapabilityUrl | RuleHits.CapabilityWord)) == 0),
        new("operator-exclusion row: C trigger-3 (capability word) cell is silent", 3,
            "T72b D6; DecisionTable.cs:129; pinned by CapabilityUrlTests.cs:103",
            (v, _) => v.Code is "silent-shape" && v.Judged is { } j && Detection.CellOf(TableRow.OperatorExclusion, RuleHits.CapabilityWord) is TableCell.Silent
                && j.Judgement.Row is TableRow.OperatorExclusion
                && (HitsOf(j) & (RuleHits.V | RuleHits.Entropy | RuleHits.Kubernetes | RuleHits.CapabilityUrl)) == 0),
        // Final review GLM M3: kept because the brief names it, but property 4 can't reach it as generated. Property 4 adds
        // only a current or previous entry whose value the vault doesn't hold yet, so a value set aside before the entry is
        // still set aside after it (left in place, listed, both times): no scalar of it becomes less caught. 0 at 10k runs.
        new("a set-aside value is left in place, not stored", 4, "brief B3a D3.2 (ExtractScan.cs:326-331)",
            (v, r) => v.Code is "vault-took" && v.Value is { } value && r.Vault.Find(value) is { Kind: VaultMatchKind.SetAside }
                && v.After is { } after && after.StartsWith("LeftInPlace", StringComparison.Ordinal)),
        new("the env-name check leaves a converted entry in place when its name holds a stored value", 4,
            "brief B5c D3 (ExtractScan.CheckEnvNames); GLM r2 I1",
            (v, _) => v.Code is "vault-took" && v.Scalar is { Position: ScalarPosition.EnvEntry } && v.After is { } after
                && after.Contains("LeftInPlace position", StringComparison.Ordinal)),
        // Brief B6c (#580), item 5: B6a's undecided entries, each decided by the owner on 2026-12-23 (OwnerDecided.cs).
        .. OwnerDecided.Cases,
    ];

    /// <summary>
    /// Brief B6c (#580), item 5: the rewrite counterpart of <see cref="Decided"/>: differences across a rewrite that the
    /// rewrite's own rule doesn't explain, each decided by the owner on 2026-12-23.
    /// </summary>
    public static IReadOnlyList<DecidedRewrite> DecidedRewrites => OwnerDecided.Rewrites;

    private static RuleHits HitsOf(ExtractScan.ScalarJudgement? j) =>
        j?.Context is { } context ? Detection.HitsOf(j.Scalar, context, j.Rules, out _) : RuleHits.None;

    // ------------------------------------------------------------------ property 1: never burn a secret

    /// <summary>
    /// A value is checkable when it carries the sentinel and the run treats it as secret: stored or left in place by an
    /// item, flagged, a hit's value (secret or quiet member), an embedded block's inner value, a comment's match, or a
    /// vault value. Short and all-digit values carry no sentinel: a companion value covers them.
    /// </summary>
    public static bool Checkable(string value) => Sentinel.Carries(value);

    /// <summary>The texts the run treats as secret (before the sentinel filter).</summary>
    public static IEnumerable<string> TreatedAsSecret(PropertyRun r)
    {
        foreach (var v in r.Run.Vault)
        {
            yield return v.Value;
            yield return v.Other;
        }
        foreach (var o in new[] { r.Dry, r.Real })
        {
            if (o.Result is not { } result)
                continue;
            foreach (var i in result.Items.Where(i => i.Action is not ItemAction.Setting && i.Reason is not ItemReasons.Elsewhere))
            {
                if (i.Value is { } value)
                    yield return value;
                if (i.StoredValue is { } stored)
                    yield return stored;
            }
            foreach (var j in o.Judged.SelectMany(f => f.Scalars))
                if (j.Judgement.Hits is not RuleHits.None && j.Scalar.Value is { } value)
                    yield return value;
            foreach (var (_, judged) in o.Judged.SelectMany(f => f.Comments))
                foreach (var text in judged.MatchTexts)
                    yield return text;
        }
    }

    public static IEnumerable<Violation> NeverBurn(PropertyRun r, IReadOnlyList<(string Label, string Text)>? outputs = null)
    {
        outputs ??= r.Outputs;
        foreach (var value in TreatedAsSecret(r).Where(t => t.Length > 0).Distinct(StringComparer.Ordinal))
        {
            if (!Checkable(value))
                continue;
            foreach (var (label, text) in outputs)
            {
                if (Leak(value, text) is { } form)
                    yield return new Violation(1, "printed", label, $"a form of [{value}] is printed: [{form}]") { Value = value, Output = label, Form = form, OutputText = text };
            }
        }
    }

    /// <summary>
    /// The first form of <paramref name="value"/> found in <paramref name="text"/> (ignoring case): the value, its JSON form,
    /// its redaction forms of 8 or more characters, or any 8 characters of the value (or its JSON form) holding a whole
    /// sentinel and its whole tag (<see cref="SentinelWindows"/>), or a sentinel's whole tag (<see cref="TagWindows"/>);
    /// null when none is. The generator writes a tag unique in
    /// its run right after every sentinel (<see cref="GenCatalog.Tag"/>), so such a window names one value, not a line
    /// number, a count or a key word.
    /// </summary>
    public static string? Leak(string value, string text)
    {
        var forms = new List<string> { value, JsonEncodedText.Encode(value).ToString() };
        forms.AddRange(OutputRedaction.Forms(value).Where(f => f.Length >= 8));
        foreach (var form in forms.Distinct())
            if (text.Contains(form, StringComparison.OrdinalIgnoreCase))
                return form;
        var json = JsonEncodedText.Encode(value).ToString();
        foreach (var window in SentinelWindows(value).Concat(SentinelWindows(json)).Concat(TagWindows(value)).Concat(TagWindows(json)))
            if (text.Contains(window, StringComparison.OrdinalIgnoreCase))
                return window;
        return null;
    }

    /// <summary>
    /// Review R2-M2: every 8-character window of <paramref name="form"/> that holds a sentinel's whole tag (the 5 characters
    /// after it) but not the whole sentinel: starting 1 to 3 characters after the sentinel. The tag is unique in its run.
    /// </summary>
    public static IEnumerable<string> TagWindows(string form)
    {
        const int TagLength = 5;
        for (var at = form.IndexOf(Sentinel.Mark, StringComparison.OrdinalIgnoreCase); at >= 0;
             at = form.IndexOf(Sentinel.Mark, at + 1, StringComparison.OrdinalIgnoreCase))
            for (var i = at + 1; i <= at + Sentinel.Mark.Length && i + 8 <= form.Length && i + 8 >= at + Sentinel.Mark.Length + TagLength; i++)
                yield return form.Substring(i, 8);
    }

    /// <summary>
    /// The 8 characters of <paramref name="form"/> from each sentinel on: the sentinel and its whole tag (every occurrence,
    /// ignoring case). A window starting before the sentinel holds only part of the tag, and another value's text (a URL's
    /// <c>ps://</c>, a prefix) shares it (100k review: seeds 290223431, 515669442), so it names no value.
    /// </summary>
    public static IEnumerable<string> SentinelWindows(string form)
    {
        for (var at = form.IndexOf(Sentinel.Mark, StringComparison.OrdinalIgnoreCase); at >= 0;
             at = form.IndexOf(Sentinel.Mark, at + 1, StringComparison.OrdinalIgnoreCase))
            if (at + 8 <= form.Length)
                yield return form.Substring(at, 8);
    }

    // ------------------------------------------------------------------ property 2: every copy accounted for

    internal const RuleHits SecretLikeHits =
        RuleHits.V | RuleHits.Entropy | RuleHits.Kubernetes | RuleHits.CapabilityUrl | RuleHits.CapabilityWord | RuleHits.Chosen;

    /// <summary>The run's stored secret-like values: a V, entropy, Kubernetes or C hit, chosen with --convert, or a vault value.</summary>
    public static HashSet<string> SecretLike(PropertyRun r)
    {
        var values = new HashSet<string>(StringComparer.Ordinal);
        foreach (var v in r.Run.Vault)
        {
            values.Add(v.Value);
            // The current value of a previous or set-aside entry is in the vault before the run too (MiMo M3).
            if (v.Kind is GenVaultKind.Previous or GenVaultKind.SetAside)
                values.Add(v.Other);
        }
        foreach (var i in r.Dry.Result?.Items ?? [])
            if (i.Stored && i.Reason is not ItemReasons.Elsewhere && i.StoredValue is { Length: > 0 } stored
                && ((i.Judgement.Hits & SecretLikeHits) != 0 || i.ChosenByConvert))
                values.Add(stored);
        return values;
    }

    public static IEnumerable<Violation> EveryCopy(PropertyRun r)
    {
        if (r.Dry.Result is not { } result)
            yield break;
        var values = SecretLike(r);
        foreach (var entry in result.Files.Where(f => f.Read).Select(f => f.Entry))
        {
            var read = entry.Result!;
            foreach (var value in values)
            {
                foreach (var s in read.Scalars.Where(s => s.Value is not null && s.End > s.Start))
                {
                    if (!Holds(s.Value!, value))
                        continue;
                    var items = r.ItemsAt(entry, s.Start, s.End).ToList();
                    if (items.Any(i => i.Action is not (ItemAction.None or ItemAction.Setting)))
                        continue;
                    yield return new Violation(2, "silent-copy", $"{entry.DisplayPath} {s.Line}:{s.Column} ({(s.IsKey ? "key" : "value")})",
                        $"a copy of [{value}] is neither converted nor listed (items: {string.Join(", ", items.Select(i => i.Action))})")
                    { Value = value, Scalar = s, Items = items, Entry = entry, Holder = s.Value };
                }
                foreach (var c in read.Comments)
                {
                    if (!Holds(c.Text, value))
                        continue;
                    var items = r.ItemsAt(entry, c.Start, c.End, c).ToList();
                    if (items.Count > 0)
                        continue;
                    yield return new Violation(2, "silent-copy", $"{entry.DisplayPath} {c.Line}:{c.Column} (comment)", $"a copy of [{value}] in a comment is not listed")
                    { Value = value, Items = items, Entry = entry, Holder = c.Text };
                }
            }
        }
    }

    /// <summary>The text is the value, or holds it: anywhere when 8 characters or more, else as a whole token (T30).</summary>
    public static bool Holds(string text, string value)
    {
        if (text == value)
            return true;
        for (var at = text.IndexOf(value, StringComparison.Ordinal); at >= 0; at = text.IndexOf(value, at + 1, StringComparison.Ordinal))
            if (value.Length >= ShortValues.MinLength || TokenBoundary.IsDelimited(text, at, value.Length))
                return true;
        return false;
    }

    // ------------------------------------------------------------------ property 3: no silent shape

    public static IEnumerable<Violation> NoSilentShape(PropertyRun r)
    {
        if (r.Dry.Result is null)
            yield break;
        foreach (var file in r.Dry.Judged)
            foreach (var j in file.Scalars.Where(j => !j.MemberOnly && !j.Scalar.IsKey))
            {
                var hits = HitsOf(j);
                if ((hits & (RuleHits.V | RuleHits.Entropy | RuleHits.Kubernetes | RuleHits.CapabilityUrl | RuleHits.CapabilityWord)) == 0)
                    continue;
                var items = r.ItemsAt(file.Entry, j.Scalar.Start, j.Scalar.End).ToList();
                if (items.Count > 0)
                    continue;
                yield return new Violation(3, "silent-shape", $"{file.Entry.DisplayPath} {j.Scalar.Line}:{j.Scalar.Column}",
                    $"[{j.Scalar.Value}] has {hits} and no item ({Projection.Judged(j.Judgement)})")
                { Value = j.Scalar.Value, Scalar = j.Scalar, Judged = j, Entry = file.Entry };
            }
    }

    // ------------------------------------------------------------------ property 4: the vault only adds

    /// <summary>How caught a location is: 0 silent, 1 suggested, 2 listed (left in place, suspicious, elsewhere), 3 converted.</summary>
    private static int Level(IEnumerable<ExtractItem> items) =>
        items.Select(i => i.Action switch
        {
            ItemAction.Converted => 3,
            ItemAction.Setting => 1,
            ItemAction.None => 0,
            _ => 2,
        }).DefaultIfEmpty(0).Max();

    /// <summary>Each scalar's and comment's level and outcome, by its model id.</summary>
    private static Dictionary<int, (int Level, string Outcome, ScannedScalar? Scalar, ExtractScan.ScalarJudgement? Judged)> Levels(PipelineOutcome o, Materialised m)
    {
        var levels = new Dictionary<int, (int, string, ScannedScalar?, ExtractScan.ScalarJudgement?)>();
        if (o.Result is not { } result)
            return levels;
        foreach (var file in o.Judged)
        {
            if (!m.Files.TryGetValue(file.Entry.FullPath, out var model))
                continue;
            foreach (var j in file.Scalars.Where(j => !j.MemberOnly))
            {
                if (model.Rendered.IdAt(j.Scalar.Start, comment: false) is not { } id)
                    continue;
                var items = result.Items.Where(i => i.File.Entry == file.Entry && i.Scalar is { } s && s.Start == j.Scalar.Start && s.IsKey == j.Scalar.IsKey).ToList();
                levels[id] = (Level(items), string.Join("; ", items.Select(i => $"{i.Action} {i.Reason}")), j.Scalar, j);
            }
            foreach (var c in file.Entry.Result!.Comments)
                if (model.Rendered.IdAt(c.Start, comment: true) is { } id)
                {
                    var items = result.Items.Where(i => i.File.Entry == file.Entry && i.Source is ItemSource.Comment && i.Line == c.Line && i.Column == c.Column).ToList();
                    levels[id] = (Level(items), string.Join("; ", items.Select(i => $"{i.Action} {i.Reason}")), null, null);
                }
        }
        return levels;
    }

    /// <summary>
    /// Adds <paramref name="entry"/> to the run's vault and scans again: no scalar or comment is less caught than before.
    /// </summary>
    public static IEnumerable<Violation> VaultOnlyAdds(HarnessWorkspace ws, PropertyRun r, GenVaultEntry entry)
    {
        var before = Levels(r.Dry, r.Files);
        using var vault = new SimVault([.. r.Run.Vault, entry]);
        var after = HarnessRunner.Scan(TodayPipeline.Instance, ws, r.Files, vault, new HarnessRunner.ScanOptions(Real: false, Explain: false));
        var levels = Levels(after, r.Files);
        // A run refused before (a --convert location that names a value it never stores) has nothing to compare.
        if (r.Dry.Result is null)
            yield break;
        if (after.Result is null)
        {
            yield return new Violation(4, "refusal", "the run", $"with {entry} the run's refusal changed") { Value = entry.Value };
            yield break;
        }
        foreach (var (id, b) in before)
        {
            if (!levels.TryGetValue(id, out var a) || a.Level >= b.Level)
                continue;
            yield return new Violation(4, "vault-took", $"model id {id}",
                $"with {entry}: {b.Outcome} (level {b.Level}) became {(a.Outcome.Length == 0 ? "silent" : a.Outcome)} (level {a.Level})")
            {
                Value = b.Scalar?.Value, Scalar = b.Scalar, Judged = b.Judged, Before = b.Outcome, After = a.Outcome,
            };
        }
    }

    // ------------------------------------------------------------------ property 6: B5g's net

    public static IEnumerable<Violation> ShortRepeatNet(PropertyRun r)
    {
        if (r.Dry.Result is not { } result)
            yield break;
        foreach (var file in r.Dry.Judged)
            foreach (var j in file.Scalars.Where(j => !j.MemberOnly && !j.Scalar.IsKey && j.PureRepeat && j.Judgement.Stored))
            {
                if (ExtractScan.StoredValueOf(j.Scalar, j.Context!) is not { } value || !ShortValues.IsShortOrNumeric(value) || j.ChosenByConvert)
                    continue;
                var items = result.Items.Where(i => ReferenceEquals(i.Scalar, j.Scalar) && i.Action is ItemAction.Converted).ToList();
                if (items.Count > 0)
                    yield return new Violation(6, "repeat-converted", $"{file.Entry.DisplayPath} {j.Scalar.Line}:{j.Scalar.Column}",
                        $"a pure repeat of [{value}] is converted") { Value = value, Scalar = j.Scalar, Judged = j, Items = items };
            }
    }

    // ------------------------------------------------------------------ property 7: -v only explains

    /// <summary>A text report with the <c>why:</c> lines (and <c>why, line n:</c>) and the <c>silenced:</c> lines removed.</summary>
    public static string WithoutExplanations(string text) =>
        string.Join("\n", text.Split('\n').Where(l => !l.StartsWith("      why: ", StringComparison.Ordinal)
            && !l.StartsWith("      why, line ", StringComparison.Ordinal) && !(l.StartsWith("  · line ", StringComparison.Ordinal) && l.Contains(": silenced: ", StringComparison.Ordinal))));

    /// <summary>A text report without the file headers (<c>&lt;path&gt;:</c>) that have no line under them.</summary>
    public static string WithoutEmptyHeaders(string text)
    {
        var lines = text.Split('\n');
        bool Header(string l) => l.EndsWith(':') && !l.StartsWith(' ') && l.Length > 1;
        return string.Join("\n", lines.Where((l, i) => !(Header(l) && (i + 1 >= lines.Length || lines[i + 1].Length == 0 || Header(lines[i + 1])))));
    }

    public static string JsonWithoutExplanations(string json)
    {
        if (json.Length == 0)
            return json;
        var node = JsonNode.Parse(json);
        Projection.Strip(node);
        return node!.ToJsonString();
    }

    public static IEnumerable<Violation> VerboseOnlyExplains(PropertyRun r)
    {
        var outputs = r.Outputs.ToDictionary(o => o.Label, o => o.Text);
        foreach (var run in new[] { "dry", "real" })
        {
            if (!outputs.ContainsKey(run + " text -v"))
                continue;
            // The real run's two renderings come from one scan with -v; the dry run's from one scan each, with and without.
            if (WithoutExplanations(outputs[run + " text -v"]) != outputs[run + " text"])
                yield return new Violation(7, "text", run + " text", "stdout with -v, its why and silenced lines removed, isn't stdout without -v:\n"
                    + Diff(WithoutExplanations(outputs[run + " text -v"]), outputs[run + " text"]));
            if (JsonWithoutExplanations(outputs[run + " json -v"]) != JsonWithoutExplanations(outputs[run + " json"]))
                yield return new Violation(7, "json", run + " json", "--json with -v, why and silenced removed, isn't --json without -v");
        }
        if (r.Dry.Warnings.SequenceEqual(r.Quiet.Warnings) is false)
            yield return new Violation(7, "stderr", "dry stderr", "stderr differs with -v");
        if ((r.Dry.Refusal is null) != (r.Quiet.Refusal is null))
            yield return new Violation(7, "refusal", "dry", "-v changes whether the run refuses");
    }

    /// <summary>The first differing line of two texts, both sides.</summary>
    public static string Diff(string a, string b)
    {
        var (la, lb) = (a.Split('\n'), b.Split('\n'));
        for (var i = 0; i < Math.Max(la.Length, lb.Length); i++)
            if (i >= la.Length || i >= lb.Length || la[i] != lb[i])
                return $"line {i + 1}: [{(i < la.Length ? la[i] : "(none)")}] vs [{(i < lb.Length ? lb[i] : "(none)")}]";
        return "(equal)";
    }
}
