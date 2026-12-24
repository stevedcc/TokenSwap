namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), items 3 and 4: the violations today's code shows outside a property's scope (or a rewrite's
/// differences) that B6a found undecided, each a named predicate with the shrunk run it was found with as its example.
/// Brief B6c (#580), item 5: the owner decided each on 2026-12-23 (its source says why); they are decided exceptions now,
/// in <see cref="Properties.Decided"/> and <see cref="Properties.DecidedRewrites"/>.
/// </summary>
internal static class OwnerDecided
{
    public static readonly IReadOnlyList<KnownCase> Cases =
    [
        new("-v prints a file header for a file whose only lines are silenced values", 7,
            "brief B5g item 0's silenced lines (ExtractCommand.TextReport: a file with only silenced lines gets its header under -v); decided by the owner 2026-12-23 (B6c row 11): under -v a file with silenced lines is shown",
            (v, r) => v.Code is "text" && r.Outputs.ToDictionary(o => o.Label, o => o.Text) is var o
                && Properties.WithoutEmptyHeaders(Properties.WithoutExplanations(o[v.Where + " -v"])) == o[v.Where])
        {
            Example = "webhook: ${ZQ9_VAR_1}   (a.yaml; with -v stdout starts \"a.yaml:\", without it has no header)",
        },
        new("a revived setting's short or numeric value, once the vault holds it, is held back as a repeat (listed, not converted)", 4,
            "brief B5g item 1's net (ExtractScan.IsHeldRepeat) meets brief B5b item 1's revival: the vault's F hit makes the setting a pure repeat; decided by the owner 2026-12-23 (B6c row 5): B5g item 1: a short or numeric repeat never spreads",
            (v, _) => v.Code is "vault-took" && v.Judged is { } j && (j.RevivedBy is not null || j.RevivedByVault is not null) && v.Before is { } before && before.StartsWith("Converted", StringComparison.Ordinal)
                && v.After is "LeftInPlace elsewhere" && v.Value is { } value && TswapCore.Extract.ShortValues.IsShortOrNumeric(value))
        {
            Example = "zq9orevive:\n  token_port: 5432\npassword: zq9orevive   (vault + current \"5432\": token_port converted before, listed after)",
        },
        new("a value stored only as a suspicious key is secret-like, but no matcher holds it, so its copies elsewhere aren't listed", 2,
            "brief B5f item A (ElsewhereScan.SecretLikeNames) meets ExtractItem.Stored (ExtractScan.cs:121: a key item counts as stored); found by GLM I5 (seed 4276260); decided by the owner 2026-12-23 (B6c row 2): a value stored only through a suspicious key is a generator's shape; no new matcher for it",
            (v, r) => v.Code is "silent-copy" && v.Value is { } value && r.Dry.Result is { } result
                && result.Items.Any(i => i.Source is TswapCore.Extract.ItemSource.Key && i.Action is TswapCore.Extract.ItemAction.Suspicious && i.Stored && i.StoredValue == value)
                && !result.Items.Any(i => i.Source is not TswapCore.Extract.ItemSource.Key && i.Stored && i.StoredValue == value))
        {
            Example = "{\"hook\": \"was Zq9FtQdVvvZKsBz1hemE6DnxbE before\", \"Zq9FtQdVvvZKsBz1hemE6DnxbE\": \"Zq9FtQdVvvZKsBz1hemE6DnxbE\"}   (f0.json: the key item is suspicious and stored, the value item suspicious and not; the copy in hook has no item)",
        },
        new("a value stored twice, once secret-like and once not (equal but for a block's final line break), has its copies listed only when the secret-like record is the one the matcher resolves to", 2,
            "ElsewhereScan.cs:134 (a matcher hit's name is one record's; brief B5f item A lists only secret-like names); found at 10k runs (seeds 33703264, 68451836); decided by the owner 2026-12-23 (B6c row 3): two records that differ by a final line break; the listing follows the record the matcher resolves to",
            (v, r) => v.Code is "silent-copy" && v.Value is { } value && r.Dry.Result is { } result
                && result.Items.Any(i => i.Stored && i.StoredValue is { } other && other != value && other.TrimEnd('\n') == value.TrimEnd('\n')
                    && !SecretLikeItem(i))
                && result.Items.Any(i => i.Stored && i.Reason is not TswapCore.Extract.ItemReasons.Elsewhere && i.StoredValue is { } twin
                    && twin.TrimEnd('\n') == value.TrimEnd('\n') && SecretLikeItem(i)))
        {
            Example = "tokenexpiration: \"was Zq9svmwgYua9ptz1goo2SCohpR before\"\nauthorization: |\n  Zq9svmwgYua9ptz1goo2SCohpR\ntoken-seconds: Zq9svmwgYua9ptz1goo2SCohpR   "
                + "(the block is K only, token-seconds K and entropy: the copy in tokenexpiration has no item)",
        },
        new("a short secret-like value inside a longer stored value that isn't secret-like has its copies there unlisted: the matcher takes the longer value's span", 2,
            "SecretMatcher.Select (SecretMatcher.cs:933-940 and :959-975: entries longest first, an overlapping span skipped) meets brief B5f item A "
            + "(ElsewhereScan lists only secret-like names); found at 100k runs (seeds 247516264, 327537759); decided by the owner 2026-12-23 (B6c row 4): the matcher takes the longest value; a short secret inside it is covered by that span",
            (v, r) => v.Code is "silent-copy" && v.Value is { } value && v.Holder is { } holder && r.Dry.Result is { } result
                && Properties.SecretLike(r) is var secretLike
                && result.Items.Any(i => i.Stored && i.Reason is not TswapCore.Extract.ItemReasons.Elsewhere && i.StoredValue is { } longer
                    && longer.Length > value.Length && Properties.Holds(longer, value) && !secretLike.Contains(longer)
                    && Properties.Holds(holder, longer) && !Properties.Holds(holder.Replace(longer, "\u0001", StringComparison.Ordinal), value)))
        {
            Example = "f1.yaml: stringData:\n  api-token: \"tls\"\nkind: Secret / f0.json: {\"pincode\": \"was tls.key before\", \"secret\": \"tls.key\"}   "
                + "(tls is stored and Kubernetes, tls.key stored K only: the copy of tls in pincode has no item)",
        },
        new("a suggestion chosen with --convert by ID whose short or numeric value the vault holds is held back as a repeat (listed, not converted)", 4,
            "brief B5g item 1's net (ExtractScan.IsHeldRepeat, ExtractScan.cs:703-705: only a Chosen hit, i.e. a choice by full location, exempts) meets brief B5d decision 1's ID choice; found at 10k runs (seed 12646643); decided by the owner 2026-12-23 (B6c row 6): once the vault holds a short or numeric value, a setting equal to it is a held repeat (row 5) and has no ID; --convert by full location stores it",
            (v, _) => v.Code is "vault-took" && v.Judged is { ChosenByConvert: true } j && !j.Judgement.Hits.HasFlag(TswapCore.Extract.RuleHits.Chosen)
                && v.Before is { } before && before.StartsWith("Converted", StringComparison.Ordinal)
                && v.After is "LeftInPlace elsewhere" && v.Value is { } value && TswapCore.Extract.ShortValues.IsShortOrNumeric(value))
        {
            Example = "f0.jsonc: {\"zq9vltsrrevive\": {\"token_port\": 5432}} with --convert of its suggestion's ID; vault + current \"5432\": converted before, listed after",
        },
        new("a key judged not secret prints its text as its key path and in the name made from it, even where that text is a secret value or part of one: "
            + "here a key that is part of a value extract doesn't read as an embedded block (a hit value with no item), or of a value only the vault holds", 1,
            "brief B6a property 1 (\"a value the run judges not secret may print, as a key path does today\") against its \"no substring of 8 or more characters\"; no brief decides the overlap; "
            + "found at 10k runs (seeds 19393631, 44259291), a key equal to a stored embedded block's inner value, which brief B6c item 4 fixed "
            + "(a stored block's inner values join S as a flagged block's do); what stays is a key that is part of a value extract doesn't read as "
            + "an embedded block (a hit value with no item, seed 103612196; a stored single-line value; a double-quoted multi-line value chosen "
            + "with --convert, seed 89270887) or of a value only the vault holds; decided by the owner 2026-12-23 (B6c row 1): a key that is part of a value extract doesn't read as an embedded block, or of a value only the vault holds, is a generator's shape; a key path prints",
            (v, r) => v.Code is "printed" && v.Value is { } value && v.OutputText is { } text
                && NotSecretKeys(r).Where(k => Properties.Leak(value, k) is not null).ToList() is { Count: > 0 } keys
                && Properties.Leak(value, WithoutKeyPrints(text, keys, r)) is null)
        {
            Example = "f1.json: {\"existingsecret\": \"was Zq9svmwg-hunter! before\", \"Zq9svmwg-hunter!\": \"was eyJZq9finduCQYrL94.eyJvC5n4aREgnr63Q.zDEnCiHyZq9ygbzi before\"}   "
                + "(existingsecret's K hit is silenced by its built-in word, so its value has no item; the second key, part of that value, prints "
                + "as its key path (\"line 3  Zq9svmwg-hunter! -> ...\") and in the name f1-zq9svmwg-hunter)",
        },
        new("a --convert choice's repeat, listed on the first real run, is converted by the second (the vault now holds the value)", 5,
            "B5g final review fix 1 (505da47: a --convert choice's repeats are listed) meets the F re-judge against the vault; brief B6a property 5 lets listings differ, not files; found at 10k runs (seeds 74889983, 78310991); decided by the owner 2026-12-23 (B6c row 7): the run that chooses one location converts only it; the next converts its copies by D4",
            (v, r) => v.Code is "changed" && r.Run.Convert.Kind is not GenConvertKind.None && r.Real.Result is { } result
                && (from c in result.Items
                    where c.ChosenByConvert && c.StoredValue is not null && c.SecretName is not null
                    from i in result.Items
                    where i.Reason is TswapCore.Extract.ItemReasons.Elsewhere && i.Value is { } copy && copy.Contains(c.StoredValue!, StringComparison.Ordinal)
                    select (Name: c.SecretName!, Repeat: i)).ToList() is { Count: > 0 } repeats
                && (v.Value is { } record
                    ? repeats.Any(x => x.Name == record)
                    : repeats.Any(x => IsRepeatsConversion(v, x.Repeat, x.Name, repeats.Where(y => y.Name == x.Name).Select(y => y.Repeat)))))
        {
            Example = "f1.yml: kind: ConfigMap / f0.yml: kind: ConfigMap, --convert <root>/f0.yml#kind@1: the first run converts f0 and lists f1's copy (exit 3); "
                + "the second, with no --convert, converts f1 (\"already in the vault\", exit 0), changing f1.yml and the record's consumers "
                + "(recognised only for the repeat's own file, whose only changed lines are its repeats, now the chosen record's marker, and the chosen record)",
        },
        new("a left-in-place value whose key path the first run redacts (a converted member in a key segment) gets a second consumers line from the second run, which prints the path whole", 5,
            "ExtractFields' consumers (ExtractFields.cs:156-172: a line is added unless the record has it) meets D7's key-path redaction "
            + "(OutputRedaction.KeyPath: a segment holding this run's member is [key]); found at 100k runs (seed 780187799); decided by the owner 2026-12-23 (B6c row 10): cosmetic: the consumers field gains one line",
            (v, r) => v.Code is "changed" && v.Value is { } record && r.Real.Result is { } result
                && result.Items.Any(i => i.Action is TswapCore.Extract.ItemAction.LeftInPlace && i.SecretName == record
                    && i.KeyPathText.Parts.Any(p => p.Kind is TswapCore.Extract.RedactedPartKind.Generated && p.Text == "[key]")
                    && i.Path.Segments().Any(s => s.Text is { } t && result.Items.Any(c => c.Action is TswapCore.Extract.ItemAction.Converted
                        && c.StoredValue is { Length: > 0 } stored && t.Contains(stored, StringComparison.OrdinalIgnoreCase)))))
        {
            Example = "f1.yml: password: Secret\n---\nsecretkeys:\n  - 3112 (shrunk at 100k with kind: Secret chosen by --convert instead): the first run "
                + "converts Secret and prints [key][0] -> f1-doc2-key-0 (position, left in place), the second secretkeys[0] (reused: vault) and adds that "
                + "consumers line to the record",
        },
        new("a revived setting's suspicious copy, left suspicious by the first run (a demoted value feeds no F pass), is converted by the second (the vault now holds it); the setting converted or left in place", 5,
            "brief B5b item 1's revival (ExtractScan.DemoteSettings: a demoted value feeds no F pass) meets D4's F against the vault on the next run; "
            + "brief B6a property 5 lets listings differ, not files; found at 100k runs (seed 355032527); decided by the owner 2026-12-23 (B6c row 9): a demoted value feeds no F pass; the next run converts the copy by D4",
            (v, r) => v.Code is "changed" && r.Real.Result is { } result
                && (from j in r.Real.Judged.SelectMany(f => f.Scalars)
                    where j.RevivedBy is not null || j.RevivedByVault is not null
                    from i in result.Items
                    where ReferenceEquals(i.Scalar, j.Scalar) && i.Stored && i.Reason is not TswapCore.Extract.ItemReasons.Elsewhere && i.SecretName is not null && i.StoredValue is not null
                    from c in result.Items
                    where c.Action is TswapCore.Extract.ItemAction.Suspicious && c.Value == i.StoredValue
                    select (Name: i.SecretName!, Copy: c)).ToList() is { Count: > 0 } copies
                && (v.Value is { } record
                    ? copies.Any(x => x.Name == record)
                    : copies.Any(x => OnlyMarkedLines(v, x.Copy, copies.Where(y => y.Name == x.Name).Select(y => y.Copy), n => n == x.Name))))
        {
            Example = "f2.yml: auth_host: thanos.yaml / f0.json: {\"metadata\": {\"hook\": \"thanos.yaml\"}}: the first run stores auth_host (revived: "
                + "hook holds it) and leaves hook suspicious; the second converts hook (# tswap: f2-auth_host:json) and adds its consumer",
        },
    ];

    /// <summary>B6a item 4: differences across a rewrite that no rewrite's own rule explains, by the rewrite's name.</summary>
    public static readonly IReadOnlyList<DecidedRewrite> Rewrites =
    [
        new("an elsewhere listing of a value stored twice, once secret-like and once not, depends on which record the matcher resolves to (here: the files' order)",
            Metamorphic.Reorder.Name,
            "ElsewhereScan.cs:134 (a matcher hit's name is the first planned record's; brief B5f item A lists only secret-like names); found by GLM I5 (seed 5828384); decided by the owner 2026-12-23 (B6c row 3): two records that differ by a final line break; the listing follows the record the matcher resolves to",
            (p, s) => OnlyElsewhereDiffers(p) && StoredTwice(p.Text, s))
        {
            Example = "f2.yml: secretkeys: |\n  11\ntotp: 11 / f1.json: {\"annotations\": \"was 11 before\"} / f0.yaml: a Secret with data.host: MTE= "
                + "(11); files in the order f2, f1, f0 list nothing for annotations, in the order f0, f2, f1 list it elsewhere",
        },
        new("a short redaction member inside a setting's key path withholds its rule (here plain ON, a value exclusion, against quoted \"ON\", silenced: secret-versiON)",
            Metamorphic.Quoting.Name,
            "SettingShapes.cs:244 and :490 (LocationMatches: a location the redaction matches prints no rule) meets the plain-only null/boolean exclusion; found by GLM I5 (seed 69109113); decided by the owner 2026-12-23 (B6c row 12): quoting changes a scalar's type, and with it the rule",
            (p, sides) => OnlyRuleNoteDiffers(p) && KeyOf(sides.Before, p.Id) is { } key
                && sides.Before.Scalars().Any(s => s.Scalar.Id != p.Id && s.Scalar.Text.Length is > 0 and < 8 && key.Contains(s.Scalar.Text, StringComparison.OrdinalIgnoreCase)
                    && sides.StylesBefore.TryGetValue(s.Scalar.Id, out var b) && sides.StylesAfter.TryGetValue(s.Scalar.Id, out var a) && b.Style != a.Style))
        {
            Example = "f0.yaml: secret-version: 'bearer' / f2.yaml: pin-code: \"ON\" quoted, then plain: the setting's rule is printed, then "
                + "\"(no rule can be printed for this location)\"",
        },
        new("a short secret value inside a setting's value makes the setting never suggested (here quoted 'n', a secret, against plain n, a boolean, in thanos.yaml)",
            Metamorphic.Quoting.Name,
            "SettingShapes.NeverSuggest (SettingShapes.cs:313-324: HoldsKnownValue finds the run's stored values in the setting's value, a short one "
            + "as a substring, not T30's whole token) meets the plain-only null/boolean exclusion; found at 100k runs (seed 143832797). "
            + "Round 4 (GLM R4-M2): the member must be stored on one side only, its stored value being what NeverSuggest finds; decided by the owner 2026-12-23 (B6c row 12): quoting changes a scalar's type, and with it the rule",
            (p, sides) => OnlyRuleNoteDiffers(p)
                && sides.Before.Scalars().Any(s => s.Scalar.Id != p.Id && s.Scalar.Text.Length is > 0 and < 8 && p.Match.Contains(s.Scalar.Text, StringComparison.OrdinalIgnoreCase)
                    && sides.StylesBefore.TryGetValue(s.Scalar.Id, out var b) && sides.StylesAfter.TryGetValue(s.Scalar.Id, out var a) && b.Style != a.Style
                    && Metamorphic.StoredOnOneSide(sides, s.Scalar.Id)))
        {
            Example = "f0.yml: auth-issuer: thanos.yaml\n---\nauth: n, then \"thanos.yaml\" and 'n': \"(no secret beside it to attach to)\", then "
                + "\"(no rule can be printed for this location)\"",
        },
    ];

    /// <summary>A stored item that makes its value secret-like (<see cref="Properties.SecretLike"/>'s rule).</summary>
    private static bool SecretLikeItem(TswapCore.Extract.ExtractItem i) => (i.Judgement.Hits & Properties.SecretLikeHits) != 0 || i.ChosenByConvert;

    /// <summary>The texts of the keys the run judges not secret (no rule hit), in the dry and the real scan.</summary>
    private static IEnumerable<string> NotSecretKeys(PropertyRun r) =>
        new[] { r.Dry, r.Real }.SelectMany(o => o.Judged).SelectMany(f => f.Scalars)
            .Where(j => j.Scalar.IsKey && j.Judgement.Hits is TswapCore.Extract.RuleHits.None && j.Scalar.Value is { Length: > 0 })
            .Select(j => j.Scalar.Value!).Distinct(StringComparer.Ordinal);

    /// <summary>
    /// A key path printed as a report's key path: after <c>line n  </c> (to <c>: </c> or <c> -&gt; </c>), after a settings
    /// line's <c>line n: </c> (to <c> (</c>), as <c>"keyPath"</c>'s value, and in a location (<c>#path@n</c>).
    /// </summary>
    private static readonly System.Text.RegularExpressions.Regex[] KeyPathFields =
    [
        new(@"(?<=line [0-9]+  )(?<p>[^\n]*?)(?=: | -> )", System.Text.RegularExpressions.RegexOptions.CultureInvariant),
        new(@"(?<=line [0-9]+: )(?<p>[^\n]*?)(?= \()", System.Text.RegularExpressions.RegexOptions.CultureInvariant),
        new(@"(?<=""keyPath"": "")(?<p>(?:[^""\\]|\\.)*)(?="")", System.Text.RegularExpressions.RegexOptions.CultureInvariant),
        new(@"(?<=#)(?<p>[^'@\s#]*)(?=@[0-9])", System.Text.RegularExpressions.RegexOptions.CultureInvariant),
    ];

    /// <summary>
    /// Review R2-I1: <paramref name="text"/> with <paramref name="keys"/> masked only where they are printed as a key path
    /// (<see cref="KeyPathFields"/>), and the record names made from a key path holding one masked wherever printed whole.
    /// </summary>
    private static string WithoutKeyPrints(string text, IReadOnlyList<string> keys, PropertyRun r)
    {
        string Mask(string field)
        {
            foreach (var key in keys)
                foreach (var form in new[] { key, System.Text.Json.JsonEncodedText.Encode(key).ToString() }.Distinct())
                    field = field.Replace(form, "<key>", StringComparison.OrdinalIgnoreCase);
            return field;
        }
        foreach (var field in KeyPathFields)
            text = field.Replace(text, m => Mask(m.Value));
        var names = new[] { r.Dry, r.Real }.Select(o => o.Result).OfType<TswapCore.Extract.ExtractScanResult>().SelectMany(x => x.Items)
            .Where(i => i.SecretName is not null && keys.Any(k => i.KeyPathText.Text.Contains(k, StringComparison.OrdinalIgnoreCase)))
            .Select(i => i.SecretName!).Distinct(StringComparer.Ordinal).OrderByDescending(n => n.Length);
        foreach (var name in names)
            text = System.Text.RegularExpressions.Regex.Replace(text, @"(?<![A-Za-z0-9_-])" + System.Text.RegularExpressions.Regex.Escape(name) + "(?![A-Za-z0-9_-])", "<name>");
        return text;
    }

    /// <summary>
    /// Review R2-I2: the changed file is <paramref name="repeat"/>'s own file, and its only changed lines are that file's
    /// listed repeats of the choice, each now holding the chosen record's marker (<c>tswap: name</c>).
    /// </summary>
    private static bool IsRepeatsConversion(Violation v, TswapCore.Extract.ExtractItem repeat, string name, IEnumerable<TswapCore.Extract.ExtractItem> repeats) =>
        OnlyMarkedLines(v, repeat, repeats, n => n == name);

    /// <summary>
    /// The changed file is <paramref name="item"/>'s own file, and its only changed lines are the lines of
    /// <paramref name="items"/> in that file, each now holding a marker (<c>tswap: name</c>, the whole name) for a name
    /// <paramref name="named"/> accepts.
    /// </summary>
    private static bool OnlyMarkedLines(Violation v, TswapCore.Extract.ExtractItem item, IEnumerable<TswapCore.Extract.ExtractItem> items, Func<string, bool> named)
    {
        if (v.Before is not { } before || v.After is not { } after
            || !item.File.Entry.FullPath.EndsWith(Path.DirectorySeparatorChar + v.Where, StringComparison.Ordinal))
            return false;
        var (b, a) = (before.Split('\n'), after.Split('\n'));
        if (b.Length != a.Length)
            return false;
        var lines = items.Where(i => i.File.Entry == item.File.Entry).Select(i => i.Line).ToHashSet();
        var changed = Enumerable.Range(0, b.Length).Where(k => b[k] != a[k]).ToList();
        return changed.Count > 0 && changed.All(k => lines.Contains(k + 1)
            && Marker.Matches(a[k]).Any(m => named(m.Groups["name"].Value)));
    }

    private static readonly System.Text.RegularExpressions.Regex Marker = new("tswap: (?<name>[A-Za-z0-9_-]+)", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>The pair's facts differ only by an <c>elsewhere</c> item on one side.</summary>
    private static bool OnlyElsewhereDiffers(Metamorphic.Pair p) =>
        p.FactsBefore.Where(f => !f.Contains(" LeftInPlace elsewhere ", StringComparison.Ordinal))
            .SequenceEqual(p.FactsAfter.Where(f => !f.Contains(" LeftInPlace elsewhere ", StringComparison.Ordinal)))
        && p.FactsBefore.Count != p.FactsAfter.Count;

    /// <summary>
    /// Two or more scalars of the run before the rewrite read as one value <paramref name="text"/> holds (a block's line
    /// break trimmed, a Kubernetes data value decoded), stored by items of which one is secret-like and one not (review R2-M1).
    /// </summary>
    private static bool StoredTwice(string text, Metamorphic.Sides sides) =>
        sides.Before.Scalars().Select(s => (s.Scalar.Id, Value: Read(s.Scalar))).Where(x => x.Value is { Length: > 0 } v && v != text && Properties.Holds(text, v))
            .GroupBy(x => x.Value).Where(g => g.Count() >= 2)
            .Any(g => g.Select(x => StoredSecretLike(sides.PBefore, x.Id)).ToList() is var twins && twins.Contains(true) && twins.Contains(false));

    /// <summary>Whether model id <paramref name="id"/>'s own stored item is secret-like (by its projected item facts); null when it has none.</summary>
    private static bool? StoredSecretLike(Projection p, int id)
    {
        bool? result = null;
        foreach (var fact in p.ByModel.GetValueOrDefault(id) ?? [])
        {
            if (!fact.StartsWith("item ", StringComparison.Ordinal) || fact.Contains(" elsewhere ", StringComparison.Ordinal) || !fact.Contains(" stored=True ", StringComparison.Ordinal))
                continue;
            var at = fact.IndexOf(" hits=", StringComparison.Ordinal) + " hits=".Length;
            var hits = Enum.Parse<TswapCore.Extract.RuleHits>(fact[at..fact.IndexOf(" row=", at, StringComparison.Ordinal)]);
            result = result is true || (hits & Properties.SecretLikeHits) != 0 || fact.Contains(" chosen=True ", StringComparison.Ordinal);
        }
        return result;
    }

    private static string? Read(GenScalar s)
    {
        if (s.Kind is not "k8s-data")
            return s.Text.TrimEnd('\n');
        try
        {
            return System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(s.Text));
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>The pair's facts differ only in its suggestion's rule and note, one side printing no rule.</summary>
    private static bool OnlyRuleNoteDiffers(Metamorphic.Pair p) =>
        p.FactsBefore.Where(f => !f.StartsWith("suggestion ", StringComparison.Ordinal)).SequenceEqual(p.FactsAfter.Where(f => !f.StartsWith("suggestion ", StringComparison.Ordinal)))
        && p.FactsBefore.Concat(p.FactsAfter).Count(f => f.StartsWith("suggestion ", StringComparison.Ordinal) && f.Contains("(no rule can be printed for this location)", StringComparison.Ordinal)) == 1;

    /// <summary>The key of the entry whose value is model id <paramref name="id"/>.</summary>
    private static string? KeyOf(GenRun run, int id) =>
        run.Entries().FirstOrDefault(e => e.Entry.Value is GenScalar s && s.Id == id).Entry?.Key;
}

/// <summary>Brief B6a (#580), item 4, decided in B6c item 5: a difference across a rewrite, recognised by a predicate, with its shrunk run.</summary>
internal sealed record DecidedRewrite(string Name, string Rewrite, string Source, Func<Metamorphic.Pair, Metamorphic.Sides, bool> Matches)
{
    public string Example { get; init; } = "";

    /// <summary>Always <see cref="KnownTags.Decided"/>: the owner decided each (brief B6c item 5).</summary>
    public string Tag => KnownTags.Decided;
}
