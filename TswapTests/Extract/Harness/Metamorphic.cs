using System.Text.RegularExpressions;
using SecretLocator;
using SecretLocator.Yaml;
using TswapCli;
using TswapCore.Extract;
using TswapCore.Markers;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 4: a rewrite of a generated run that must not change any scalar's projected outcome. Each has a
/// stated domain (<see cref="Apply"/> returns null for a run outside it) and its decided differences
/// (<see cref="Decided"/>: the rule that makes a scalar's outcome differ, or null).
/// </summary>
internal sealed record Rewrite(
    string Name,
    Func<GenRun, Random, GenRun?> Apply,
    Func<Metamorphic.Pair, string?> Decided)
{
    public override string ToString() => Name;
}

/// <summary>Brief B6a (#580), item 4: the rewrites, and the check that pairs scalars across one by the model's ids.</summary>
internal static class Metamorphic
{
    /// <summary>One model id on both sides of a rewrite: its text, the style it was written in, and its facts.</summary>
    internal sealed record Pair(int Id, string Text, string What, GenStyle? Before, GenStyle? After, IReadOnlyList<string> FactsBefore,
        IReadOnlyList<string> FactsAfter, bool InYaml)
    {
        /// <summary>The generator's value kind (<c>env:</c> for a Compose list entry, <c>inside:</c> for a value in longer text).</summary>
        public string Kind { get; init; } = "";

        /// <summary>The file the generator wrote it in.</summary>
        public string File { get; init; } = "";

        /// <summary>
        /// The container a value is a direct child of, as its file, document and the container's ordinal there (round 4,
        /// GLM R4-M1: production's targets are values of the same mapping, SettingShapes.cs:447); empty for a key or comment.
        /// </summary>
        public string Parent { get; init; } = "";

        /// <summary>What a rule reads: a Compose list entry's value part (after the first <c>=</c>), else the text (GLM I3).</summary>
        public string Match => Kind.StartsWith("env:", StringComparison.Ordinal) && Text.IndexOf('=') is >= 0 and var eq ? Text[(eq + 1)..] : Text;

        /// <summary>
        /// The value it copies, for the copy relation: a Kubernetes data value's decoded text (100k review: the generator
        /// writes it as another value's encoding; a rule still reads the encoded text, so <see cref="Match"/> keeps it), else
        /// <see cref="Match"/>.
        /// </summary>
        public string Copied => Kind is "k8s-data" && Decoded(Text) is { } decoded ? decoded : Match;

        private static string? Decoded(string text)
        {
            try
            {
                return System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(text));
            }
            catch (FormatException)
            {
                return null;
            }
        }

        /// <summary>Where the generator writes a copy of another value: longer text, an env entry, a comment or a key.</summary>
        public bool CopyPlace => What is not "value" || Kind.StartsWith("inside:", StringComparison.Ordinal) || Kind.StartsWith("env:", StringComparison.Ordinal);

        public override string ToString() =>
            $"{What} {Id} [{Text}] ({Before?.ToString() ?? "-"} -> {After?.ToString() ?? "-"}):\n      before: "
            + string.Join("\n              ", FactsBefore) + "\n      after:  " + string.Join("\n              ", FactsAfter);
    }

    /// <summary>A difference across a rewrite: the pair, and how it is explained (a decided rule, a knock-on, a decided difference) or null.</summary>
    internal sealed record Difference(Pair Pair, string? Explained)
    {
        public override string ToString() => Pair + (Explained is null ? "" : "\n      explained: " + Explained);
    }

    // ------------------------------------------------------------------ the rewrites

    public static readonly Rewrite Reorder = new("reordering keys, documents and files", ReorderRun, _ => null);

    public static readonly Rewrite YamlJson = new("YAML <-> JSON", SwapFormats, _ => null);

    public static readonly Rewrite Quoting = new("quoting style", Requote, QuotingDecided);

    public static readonly Rewrite AddKey = new("adding an unrelated key", AddUnrelatedKey, _ => null);

    public static readonly Rewrite Split = new("splitting a file at document boundaries", SplitFile, _ => null);

    public static readonly IReadOnlyList<Rewrite> All = [Reorder, YamlJson, Quoting, AddKey, Split];

    /// <summary>The unrelated key and value <see cref="AddKey"/> adds (no listed word, no shape, equal to no other value).</summary>
    public const string UnrelatedKey = "hedgerow";

    public const string UnrelatedValue = "meadowlarkquiet";

    private static void Shuffle<T>(List<T> list, Random r)
    {
        for (var i = list.Count - 1; i > 0; i--)
        {
            var j = r.Next(i + 1);
            (list[i], list[j]) = (list[j], list[i]);
        }
    }

    private static string Shape(GenRun run) => string.Join("\n", run.Files.Select(f => f.Name + ":" + GenRender.Render(f).Text));

    /// <summary>Keys inside every mapping, the documents of every YAML file, and the files; comments travel with their entries.</summary>
    private static GenRun? ReorderRun(GenRun run, Random r)
    {
        var copy = run.Clone();
        foreach (var file in copy.Files)
        {
            if (file.Format is GenFormat.Yaml)
                Shuffle(file.Docs, r);
            foreach (var map in file.Docs.SelectMany(d => GenRun.Nodes(d.Root)).OfType<GenMap>())
                Shuffle(map.Entries, r);
        }
        Shuffle(copy.Files, r);
        return Shape(copy) == Shape(run) && copy.Files.Select(f => f.Name).SequenceEqual(run.Files.Select(f => f.Name)) ? null : copy;
    }

    /// <summary>The domain of YAML <-> JSON: an untyped string, or a number whose text is a valid JSON number.</summary>
    private static bool PlainTextOk(string text) =>
        text.Length > 0 && !text.Any(c => char.IsControl(c) || c == '\uFEFF') && !TswapMarkers.MarkerText.IsMatch(text);

    private static bool YamlInDomain(GenFile file)
    {
        if (file.Format is not GenFormat.Yaml || file.Docs.Count != 1)
            return false;
        foreach (var node in GenRun.Nodes(file.Docs[0].Root))
        {
            switch (node)
            {
                case GenSeq:
                    return false;
                case GenMap m when m.Flow || m.Entries.Count == 0 || m.Entries.Any(e => e.Comment is not null || e.Trailing is not null || !PlainTextOk(e.Key)):
                    return false;
                case GenScalar s:
                    if (s.Tag is not null || !PlainTextOk(s.Text))
                        return false;
                    var style = GenRender.YamlStyleOf(s, flow: false);
                    if (style is GenStyle.Plain)
                    {
                        if (PlainScalarTypes.IsNullOrBool(s.Text))
                            return false;
                        if (YamlTypes.Resolve12(s.Text) is "int" or "float" && !GenRender.IsJsonNumber(s.Text))
                            return false;
                        if (YamlTypes.Resolve12(s.Text) is not ("int" or "float" or "str") || PlainScalarTypes.IsLeadingZeroInteger(s.Text))
                            return false;
                    }
                    else if (style is not (GenStyle.Single or GenStyle.Double))
                        return false;
                    break;
            }
        }
        return true;
    }

    private static bool JsonInDomain(GenFile file)
    {
        if (file.Format is GenFormat.Yaml || file.Docs.Count != 1)
            return false;
        foreach (var node in GenRun.Nodes(file.Docs[0].Root))
        {
            switch (node)
            {
                case GenSeq:
                    return false;
                case GenMap m when m.Entries.Count == 0 || m.Entries.Any(e => e.Comment is not null || e.Trailing is not null || !PlainTextOk(e.Key)):
                    return false;
                case GenScalar { Style: GenStyle.JsonString } s when PlainTextOk(s.Text) && JsonTokenIsString(s):
                    break;
                case GenScalar { Style: GenStyle.JsonNumber } s when GenRender.IsJsonNumber(s.Text) && YamlTypes.Resolve12(s.Text) is "int" or "float"
                    && !PlainScalarTypes.IsLeadingZeroInteger(s.Text):
                    break;
                case GenScalar:
                    return false;
            }
        }
        return true;
    }

    /// <summary>A JSON string scalar whose text is written as a JSON string (a JSON number style whose text isn't one is too).</summary>
    private static bool JsonTokenIsString(GenScalar s) => GenRender.JsonScalar(s).StartsWith('"');

    private static string Renamed(GenRun run, string name, string extension)
    {
        var stem = name[..^Path.GetExtension(name).Length];
        var candidate = stem + extension;
        for (var n = 2; run.Files.Any(f => f.Name == candidate); n++)
            candidate = $"{stem}-{n}{extension}";
        return candidate;
    }

    /// <summary>Every YAML file in the domain becomes JSON, every JSON file in it YAML (null when no file is in it).</summary>
    private static GenRun? SwapFormats(GenRun run, Random r)
    {
        var copy = run.Clone();
        var changed = false;
        foreach (var file in copy.Files)
        {
            if (YamlInDomain(file))
            {
                foreach (var s in GenRun.Nodes(file.Docs[0].Root).OfType<GenScalar>())
                    s.Style = GenRender.YamlStyleOf(s, flow: false) is GenStyle.Plain && YamlTypes.Resolve12(s.Text) is "int" or "float"
                        ? GenStyle.JsonNumber : GenStyle.JsonString;
                file.Name = Renamed(copy, file.Name, ".json");
                file.Format = GenFormat.Json;
                changed = true;
            }
            else if (JsonInDomain(file))
            {
                foreach (var s in GenRun.Nodes(file.Docs[0].Root).OfType<GenScalar>())
                    s.Style = s.Style is GenStyle.JsonNumber ? GenStyle.Plain : GenStyle.Double;
                file.Name = Renamed(copy, file.Name, ".yaml");
                file.Format = GenFormat.Yaml;
                changed = true;
            }
        }
        return changed ? copy : null;
    }

    /// <summary>
    /// Every untagged plain, single- or double-quoted YAML value scalar gets another of the three (the text unchanged; a style
    /// that can't carry it falls back to double, as the writer does). A --convert target that would be a value exclusion
    /// written plain is left out of the run's choices (by <see cref="QuotingChoices"/>, on both sides).
    /// </summary>
    private static GenRun? Requote(GenRun run, Random r)
    {
        var copy = run.Clone();
        var changed = false;
        foreach (var file in copy.Files.Where(f => f.Format is GenFormat.Yaml))
        {
            foreach (var s in file.Docs.SelectMany(d => GenRun.Nodes(d.Root)).OfType<GenScalar>())
            {
                if (s.Tag is not null || s.Style is not (GenStyle.Plain or GenStyle.Single or GenStyle.Double))
                    continue;
                GenStyle[] others = [.. new[] { GenStyle.Plain, GenStyle.Single, GenStyle.Double }.Where(x => x != s.Style)];
                s.Style = others[r.Next(2)];
                changed = true;
            }
        }
        return changed ? copy : null;
    }

    /// <summary>The run with every --convert target removed whose text would be a value exclusion written plain (both sides of the quoting rewrite).</summary>
    public static GenRun QuotingChoices(GenRun run)
    {
        var copy = run.Clone();
        var texts = copy.Scalars().ToDictionary(s => s.Scalar.Id, s => s.Scalar.Text);
        bool Excluded(int id) => texts.TryGetValue(id, out var t) && (t.Length == 0 || PlainScalarTypes.IsNullOrBool(t));
        copy.Convert.Scalars.RemoveAll(Excluded);
        copy.Convert.Suggested?.RemoveAll(Excluded);
        return copy;
    }

    /// <summary>One entry added to a plain document's top mapping, at a seeded place (null when the run has no plain document).</summary>
    private static GenRun? AddUnrelatedKey(GenRun run, Random r)
    {
        var copy = run.Clone();
        var docs = copy.Files.SelectMany(f => f.Docs.Select(d => (f, d))).Where(x => x.d.Kind is "plain"
            && x.d.Root.Entries.All(e => e.Key != UnrelatedKey)).ToList();
        if (docs.Count == 0 || copy.Texts().Contains(UnrelatedValue))
            return null;
        var (file, doc) = docs[r.Next(docs.Count)];
        var next = NextId(copy);
        doc.Root.Entries.Insert(r.Next(doc.Root.Entries.Count + 1), new GenEntry
        {
            KeyId = next, Key = UnrelatedKey,
            Value = new GenScalar { Id = next + 1, Text = UnrelatedValue, Style = file.Format is GenFormat.Yaml ? GenStyle.Plain : GenStyle.JsonString, Kind = "unrelated" },
        });
        return copy;
    }

    /// <summary>The first model id no node of <paramref name="run"/> uses.</summary>
    public static int NextId(GenRun run) =>
        1 + run.Scalars().Select(s => s.Scalar.Id)
            .Concat(run.Entries().SelectMany(e => new[] { e.Entry.KeyId, e.Entry.CommentId, e.Entry.TrailingId }))
            .DefaultIfEmpty(0).Max();

    /// <summary>A YAML file of two or more documents split in two at a seeded document boundary (documents stay whole).</summary>
    private static GenRun? SplitFile(GenRun run, Random r)
    {
        var copy = run.Clone();
        var files = copy.Files.Where(f => f.Format is GenFormat.Yaml && f.Docs.Count >= 2).ToList();
        if (files.Count == 0)
            return null;
        var file = files[r.Next(files.Count)];
        var at = 1 + r.Next(file.Docs.Count - 1);
        var second = new GenFile { Name = Renamed(copy, file.Name.Replace(".yaml", "-part2.yaml", StringComparison.Ordinal), ".yaml"), Format = file.Format, Docs = file.Docs[at..] };
        file.Docs = file.Docs[..at];
        copy.Files.Insert(copy.Files.IndexOf(file) + 1, second);
        return copy;
    }

    // ------------------------------------------------------------------ decided differences

    /// <summary>
    /// The quoting rewrite's decided differences, by the rule that makes them: a typed plain text (number, null, boolean)
    /// against the same text quoted, and the plan's style trial (a control character or U+FEFF, plain or single against
    /// double).
    /// </summary>
    private static string? QuotingDecided(Pair p)
    {
        if (p.Before is not { } a || p.After is not { } b || a == b || !p.InYaml)
            return null;
        var plainCrossed = (a is GenStyle.Plain) != (b is GenStyle.Plain);
        var text = p.Match;
        if (plainCrossed && PlainScalarTypes.IsNullOrBool(text))
            return p.FactsBefore.Concat(p.FactsAfter).Any(f => f.Contains("silencer=" + Silencers.QuotedBoolean, StringComparison.Ordinal))
                ? "the plain-only null and boolean value exclusion (Exclusions.cs:52-53) against the quoted-boolean silencer (Exclusions.cs:216, B5f D.3)"
                : "the plain-only null and boolean value exclusion (Exclusions.cs:52-53)";
        if (plainCrossed && PlainScalarTypes.IsLeadingZeroInteger(text))
            return "the leading-zero ambiguous-number rule (Detection.cs:300)";
        if (plainCrossed && PlainScalarTypes.IsTyped(text))
            return p.FactsBefore.Concat(p.FactsAfter).Any(f => f.Contains("Fallback", StringComparison.Ordinal) || f.Contains("Capability", StringComparison.Ordinal))
                ? "the C fallback's string-scalar rule (B5b item 3, CapabilityUrls.cs:71-77)"
                : "the quoted-number rule (Exclusions.IsCount, B5b item 5)";
        if ((a is GenStyle.Double) != (b is GenStyle.Double) && text.Any(c => char.IsControl(c) || c == '\uFEFF'))
            return "the plan's style trial (MarkerFill.SingleSafe, MarkerFill.cs:45-46: style-not-exact)";
        return null;
    }

    // ------------------------------------------------------------------ the check

    private static readonly Regex Reused = new(@" reused=\S+", RegexOptions.CultureInvariant);

    /// <summary>A suggestion rule's file path, document and duplicate ordinal (<c>'path#key@n'</c>, <c>'path#key@n~m'</c>): a location, so masked as <c>reused</c> is (GLM I2).</summary>
    private static readonly Regex RuleLocation = new(@"(attach-setting ')[^#']*#([^']*?)@[0-9]+(?:~[0-9]+)?'", RegexOptions.CultureInvariant);

    /// <summary>A fact as the comparison sees it: <c>reused</c> removed, a rule's path and document masked.</summary>
    public static string Masked(string fact) => RuleLocation.Replace(Reused.Replace(fact, ""), "$1<path>#$2@<n>'");

    /// <summary>Each model id's text and what it is (a value, key or comment).</summary>
    private static Dictionary<int, (string Text, string What, string Kind, string File)> Texts(GenRun run)
    {
        var all = new Dictionary<int, (string, string, string, string)>();
        foreach (var (f, s) in run.Scalars())
            all[s.Id] = (s.Text, "value", s.Kind, f.Name);
        foreach (var (f, e) in run.Entries())
        {
            all[e.KeyId] = (e.Key, "key", "", f.Name);
            if (e.Comment is { } c)
                all[e.CommentId] = (c, "comment", "", f.Name);
            if (e.Trailing is { } t)
                all[e.TrailingId] = (t, "comment", "", f.Name);
        }
        return all;
    }

    /// <summary>The two sides of a rewrite as a decided difference reads them: the runs, their projections and the styles written.</summary>
    internal sealed record Sides(GenRun Before, GenRun After, Projection PBefore, Projection PAfter,
        IReadOnlyDictionary<int, (GenStyle Style, bool Yaml)> StylesBefore, IReadOnlyDictionary<int, (GenStyle Style, bool Yaml)> StylesAfter);

    public static Sides SidesOf(GenRun before, Materialised mb, PipelineOutcome ob, GenRun after, Materialised ma, PipelineOutcome oa) =>
        new(before, after, Projection.Of(ob, mb), Projection.Of(oa, ma), Styles(mb), Styles(ma));

    private static Dictionary<int, (GenStyle Style, bool Yaml)> Styles(Materialised m) =>
        m.Files.Values.SelectMany(f => f.Rendered.Styles.Select(kv => (kv.Key, (kv.Value, f.File.Format is GenFormat.Yaml))))
            .GroupBy(x => x.Key).ToDictionary(g => g.Key, g => g.First().Item2);

    /// <summary>
    /// Every model id present on both sides whose facts differ (names, IDs and <c>reused</c> masked), each explained by
    /// <paramref name="rewrite"/>'s decided rule, as a knock-on of one, or as a decided difference; a refusal on one side only
    /// is a difference of the run (id 0).
    /// </summary>
    public static List<Difference> Compare(Rewrite rewrite, GenRun before, Materialised mb, PipelineOutcome ob, GenRun after,
        Materialised ma, PipelineOutcome oa) => Compare(rewrite, before, mb, ob, after, ma, oa, out _);

    /// <inheritdoc cref="Compare(Rewrite, GenRun, Materialised, PipelineOutcome, GenRun, Materialised, PipelineOutcome)"/>
    /// <param name="paired">How many model ids with facts were paired across the rewrite (a vacuous pairing shows as 0).</param>
    public static List<Difference> Compare(Rewrite rewrite, GenRun before, Materialised mb, PipelineOutcome ob, GenRun after,
        Materialised ma, PipelineOutcome oa, out int paired)
    {
        paired = 0;
        var differences = new List<Difference>();
        if ((ob.Result is null) != (oa.Result is null))
        {
            differences.Add(new Difference(new Pair(0, "", "run", null, null, [ob.Refusal ?? "report"], [oa.Refusal ?? "report"], false), null));
            return differences;
        }
        var sides = SidesOf(before, mb, ob, after, ma, oa);
        var (pb, pa, sb, sa) = (sides.PBefore, sides.PAfter, sides.StylesBefore, sides.StylesAfter);
        var tb = Texts(before);
        var ta = Texts(after);
        var parents = Parents(before);
        List<string> Facts(Projection p, int id) =>
            [.. (p.ByModel.GetValueOrDefault(id) ?? []).Select(Masked).Order(StringComparer.Ordinal)];
        var pairs = new List<Pair>();
        foreach (var (id, (text, what, kind, file)) in tb)
        {
            if (!ta.ContainsKey(id))
                continue;
            var fb = Facts(pb, id);
            var fa = Facts(pa, id);
            if (fb.Count > 0)
                paired++;
            if (fb.SequenceEqual(fa))
                continue;
            pairs.Add(new Pair(id, text, what, sb.TryGetValue(id, out var x) ? x.Style : null, sa.TryGetValue(id, out var y) ? y.Style : null,
                fb, fa, sb.TryGetValue(id, out var z) && z.Yaml && sa.TryGetValue(id, out var w) && w.Yaml) { Kind = kind, File = file, Parent = parents.GetValueOrDefault(id, "") });
        }
        // Each pair: its rewrite's decided rule; then, to a fixed point, a knock-on of an explained pair by the generator's own
        // copy relation (MiMo M2): the same text (a repeat; an env entry by its value part), or a copy place (longer text, an
        // env entry, a comment, a key) holding the other's text; then a decided difference (brief B6c item 5).
        var explained = new Dictionary<int, string>();
        foreach (var p in pairs)
            if (rewrite.Decided(p) is { } rule)
                explained[p.Id] = rule;
        for (var changed = true; changed;)
        {
            changed = false;
            foreach (var p in pairs.Where(p => !explained.ContainsKey(p.Id)))
            {
                var cause = pairs.FirstOrDefault(c => explained.ContainsKey(c.Id) && (Copies(p, c) || Targets(p, c)));
                if (cause is null)
                    continue;
                explained[p.Id] = "knock-on of " + cause.Id + ": " + explained[cause.Id];
                changed = true;
            }
        }
        foreach (var p in pairs)
        {
            var why = explained.GetValueOrDefault(p.Id);
            if (why is null && Properties.DecidedRewrites.FirstOrDefault(q => q.Rewrite == rewrite.Name && q.Matches(p, sides)) is { } decided)
                why = "decided: " + decided.Name;
            differences.Add(new Difference(p, why));
        }
        return differences;
    }

    /// <summary>The generator's copy relation between two pairs: equal texts, or a copy place holding the other's text.</summary>
    private static bool Copies(Pair p, Pair c)
    {
        if (p.Copied.Length == 0 || c.Copied.Length == 0)
            return false;
        if (p.Copied == c.Copied || p.Text == c.Text)
            return true;
        return (p.CopyPlace && Properties.Holds(p.Text, c.Copied)) || (c.CopyPlace && Properties.Holds(c.Text, p.Copied));
    }

    /// <summary>Each value's container (<see cref="Pair.Parent"/>): its file, document and the container's ordinal in the document.</summary>
    private static Dictionary<int, string> Parents(GenRun run)
    {
        var parents = new Dictionary<int, string>();
        foreach (var f in run.Files)
            for (var d = 0; d < f.Docs.Count; d++)
            {
                var ordinal = 0;
                foreach (var node in GenRun.Nodes(f.Docs[d].Root))
                {
                    var children = node switch
                    {
                        GenMap m => m.Entries.Select(e => e.Value),
                        GenSeq q => q.Items,
                        _ => null,
                    };
                    if (children is null)
                        continue;
                    var parent = $"{f.Name}|d{d}|c{ordinal++}";
                    foreach (var child in children.OfType<GenScalar>())
                        parents[child.Id] = parent;
                }
            }
        return parents;
    }

    /// <summary>
    /// 100k review: a setting's knock-on through its target (B3b D2: a setting's rule is printed only when a secret beside
    /// it can be its target). <paramref name="p"/>'s facts differ only in its suggestion, one side "no secret beside it"
    /// and the other a printed rule, and <paramref name="c"/>, in the same mapping (round 4, GLM R4-M1: a target is a
    /// value of the setting's own mapping, SettingShapes.cs:447), is stored on one side only.
    /// </summary>
    internal static bool Targets(Pair p, Pair c)
    {
        static bool Suggestion(string f) => f.StartsWith("suggestion ", StringComparison.Ordinal);
        if (p.Parent.Length == 0 || p.Parent != c.Parent || p.Id == c.Id
            || !p.FactsBefore.Where(f => !Suggestion(f)).SequenceEqual(p.FactsAfter.Where(f => !Suggestion(f))))
            return false;
        var (before, after) = (p.FactsBefore.Where(Suggestion).ToList(), p.FactsAfter.Where(Suggestion).ToList());
        static bool NoTarget(List<string> s) => s.Count == 1 && s[0].Contains(" rule=- note=" + TswapCore.Extract.SettingShapes.NoTargetNote, StringComparison.Ordinal);
        static bool Printed(List<string> s) => s.Count == 1 && s[0].Contains(" rule=sudo tswap extract rule add attach-setting ", StringComparison.Ordinal);
        return ((NoTarget(before) && Printed(after)) || (Printed(before) && NoTarget(after))) && Stored(c.FactsBefore) != Stored(c.FactsAfter);
    }

    /// <summary>Whether a model id's facts show an item of it stored.</summary>
    public static bool Stored(IEnumerable<string> facts) =>
        facts.Any(f => f.StartsWith("item ", StringComparison.Ordinal) && f.Contains(" stored=True ", StringComparison.Ordinal));

    /// <summary>Whether <paramref name="id"/> is stored on one side of a rewrite only.</summary>
    public static bool StoredOnOneSide(Sides sides, int id) =>
        Stored(sides.PBefore.ByModel.GetValueOrDefault(id) ?? []) != Stored(sides.PAfter.ByModel.GetValueOrDefault(id) ?? []);

    /// <summary>The root rule of an explanation (a knock-on's cause's rule).</summary>
    public static string Root(string explained) =>
        explained.StartsWith("knock-on of ", StringComparison.Ordinal) ? Root(explained[(explained.IndexOf(": ", StringComparison.Ordinal) + 2)..]) + " (knock-on)" : explained;

    /// <summary>
    /// <paramref name="run"/> with an ID choice pinned to its suggestions' scalars (their model ids, from a first dry run), so
    /// the rewritten run chooses the same suggestions; other choices are by model id already.
    /// </summary>
    public static GenRun Pinned(HarnessWorkspace ws, GenRun run)
    {
        if (run.Convert.Kind is not GenConvertKind.Ids || run.Convert.Suggested is not null)
            return run;
        var copy = run.Clone();
        var m = ws.Write(copy);
        using var vault = new SimVault(copy.Vault);
        var fs = new FakeRulesFileSystem();
        if (copy.Operator is { IsEmpty: false } rules)
            fs.WithFile(rules.Json());
        using (new RulesSeams(RulesSeams.Fake(fs), FakeNamespaceCalls.Proved()))
        {
            var dry = DecisionPipeline.Run(new ExtractRequest(m.Paths, ws.Root, null, ExtractFileFacts.Instance, _ => { }) { Vault = vault });
            var suggestions = dry.Result?.Suggestions ?? [];
            copy.Convert.Suggested = suggestions.Count == 0 ? [] :
                [.. copy.Convert.Picks.Select(p => HarnessRunner.ModelIdOf(m, suggestions[p % suggestions.Count].Item)).OfType<int>().Distinct()];
        }
        return copy;
    }
}
