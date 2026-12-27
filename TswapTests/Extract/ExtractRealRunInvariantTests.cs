using System.Text;
using System.Text.Json;
using SecretLocator;
using SecretLocator.Yaml;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using TswapCore.Fields;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using TswapCore.Markers;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3a (#171), Task 8: the generated invariant test for real runs. A deterministic generator (a fixed seed per case,
/// no clock) writes 400 YAML files crossing the design's shapes, plants values into a fresh vault per case through the
/// commands the tests use (ingest, ingest --rotate, field set, the set-aside helper), runs a real extract, and checks
/// I1-I7 and the floors. Failures name the case, never a value.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExtractRealRunInvariantTests
{
    private const int Cases = 400;

    private static readonly string[] Allowed = ["1234", "1e5", "1_000", "2001-12-14", "letterled"];

    /// <summary>One generated case: its file, the values it plants and holds, and the marker lines to drop before I3.</summary>
    private sealed class Case
    {
        public required int I { get; init; }
        public required string Text { get; set; }
        public required string[] Values { get; init; }
        public List<string> Secrets { get; } = [];
        public bool Malformed { get; set; }

        /// <summary>Brief B3b (#171), Task 5: the attach planting's kind (right, wrong, kept), or null for none.</summary>
        public string? Attach { get; set; }

        /// <summary>The attach document's number (its entry's <c>@d</c>).</summary>
        public int AttachDocument { get; set; }
        public string Label => $"case {I}";
    }

    private static string V0(int i)
    {
        // The case's first value: an evil value where it fits a stored value, else a generated one.
        var evil = EvilValues.Cases[i % EvilValues.Cases.Count].Value.TrimEnd();
        return evil.Length is > 0 and <= 200 && !evil.Contains('\0') && evil.Distinct().Count() > 1 && !evil.Contains("tswap", StringComparison.Ordinal)
            ? evil + $"-{i}"
            : $"Zq9-first-{i}";
    }

    private static string Quote(string value) => "\"" + Apply.EscapeForDoubleQuotes(value) + "\"";

    private static string Styled(string value, int style) => style switch
    {
        0 when MarkerFill.PlainSafe(value) && !value.Contains('\n') => value,
        1 when MarkerFill.SingleSafe(value) && !value.Contains('\n') => "'" + value.Replace("'", "''") + "'",
        _ => Quote(value),
    };

    private static Case Generate(int i)
    {
        var plain = Allowed[i % Allowed.Length] is "letterled" ? $"letterled{i}" : Allowed[i % Allowed.Length];
        string[] values = [V0(i), $"Zq9-prev-{i}", plain, $"Zq9-four-{i}"];
        var b = new StringBuilder();
        void L(string line) => b.Append(line).Append('\n');
        L($"password: {Styled(values[0], i % 3)}");
        L($"token: {Styled(values[0], (i + 1) % 3)}");
        // Brief B5f (#557), item A: random-looking (an entropy hit), so its repeat in the comment below is listed.
        L($"secret: Zq9-new-{i}-Rm7kT4pX2nB8vW");
        L($"api_key: {values[1]}");
        L($"pin: {values[2]}");
        L($"passphrase: {values[3]}");
        L($"note: {values[3]}");
        L($"existing_note: Zq9-new-{i}-Rm7kT4pX2nB8vW");
        L($"skipme: {values[3]}");
        L($"# note Zq9-new-{i}-Rm7kT4pX2nB8vW");
        L($"note_esc: \"Zq9-new\\u002D{i}-Rm7kT4pX2nB8vW\"");
        L("pin3: 77");
        L("# 77");
        switch (i % 5)
        {
            case 0: L($"password_refused: {new[] { "0123", "yes", "~", "<<", "=" }[i / 5 % 5]}"); break;
            case 1: L($"flowmap: {{password: Zq9-flow-{i}}}"); break;
            case 2: L($"password_tagged: !!str Zq9-pos-{i}"); break;
            case 3: L($"tokens:\n  - Zq9-seq-{i}"); break;
            case 4: L($"secret_block: |\n  Zq9-block-{i}"); break;
        }
        switch (i % 7)
        {
            case 2: L($"password_m: Zq9-mt-{i}  # tswap: x"); break;
            case 3: L("pin2: 0123"); break;
            case 4: L($"\"Zq9-key-{i}\": 1"); break;
            case 5: L("ghp_abcdefghijklmnopqrstuvwxyz0123456789: 1"); break;
        }
        // Brief B5c Task 4 (#557 finding 3): a Compose list entry, block plain, block double or the last of a flow line.
        switch (i % 3)
        {
            case 0: L($"environment:\n  - DB_PASSWORD=Zq9-env-{i}"); break;
            case 1: L($"environment:\n  - \"API_TOKEN=Zq9-envq-{i}\""); break;
            case 2: L($"environment: [MODE=batch, \"REDIS_PASSWORD=Zq9-envf-{i}\"]"); break;
        }
        var c = new Case { I = i, Text = "", Values = values };
        if (i % 13 == 0)
            L("old: \"\"  # tswap: other-secret");
        if (i % 13 == 1)
        {
            L("bad: \"\"  # tswap: n:bogus");
            c.Malformed = true;
        }
        if (i % 25 == 15)
            L("secret_long: " + EvilValues.LongValue(Validation.MaxIngestedLength + 1));
        if (i % 11 == 6)
            L($"api_key: Zq9-dup-{i}");
        if (i % 8 == 1)
            L($"---\nkind: Secret\ndata:\n  k: {Convert.ToBase64String(Encoding.UTF8.GetBytes($"Zq9-k8s-{i}"))}\nstringData:\n  s: Zq9-sd-{i}");
        if (i % 9 == 4)
            L($"---\npassword: Zq9-doc2-{i}\n---\ntoken: Zq9-doc3-{i}");
        // Brief B3b (#171), Task 5: a document of its own, appended last, holding a token and a setting beside it.
        if (i % 20 == 9 && !OperatingSystem.IsWindows())
        {
            L($"---\ntoken: Zq9-at-{i}\ntoken_url: {AttachUrl}");
            c.Attach = i % 40 == 9 ? "right" : i % 80 == 29 ? "wrong" : "kept";
            c.AttachDocument = 2 + (i % 8 == 1 ? 1 : 0) + (i % 9 == 4 ? 2 : 0);
        }
        var text = b.ToString();
        if (i % 4 == 2)
            text = text.Replace("\n", "\r\n");
        if (i % 6 == 5)
            text = "\uFEFF" + text;
        c.Text = text;
        return c;
    }

    /// <summary>The case's plantings (each its own value), through the commands.</summary>
    private static void Plant(ScanFixture f, Case c)
    {
        var i = c.I;
        f.Machine.Ok("Zq9-other-secret-value", "ingest", "other-secret");
        if (i % 2 == 1)
            f.Machine.Ok(c.Values[0], "ingest", "planted-current");
        if (i % 10 == 3)
        {
            f.Machine.Ok(c.Values[1], "ingest", "planted-rotated");
            f.Machine.Ok($"Zq9-rotated-to-{i}", "ingest", "--rotate", "planted-rotated");
        }
        if (i % 10 == 7)
        {
            f.Machine.Ok(c.Values[2], "ingest", "planted-typed");
            var other = YamlTypes.Resolve12(c.Values[2]) is "int" or "float" ? "str/str" : "int/int";
            f.Machine.Ok("", "field", "set", "planted-typed", "plain-type=" + other);
        }
        if (i % 25 == 5)
            ExtractVaultTests.SetAsideOn(f, "planted-aside", aside: c.Values[3], current: $"Zq9-aside-current-{i}");
        // Brief B3b (#171), Task 5: the attach entry; a kept case's target exists already, its field set by another label.
        var rules = "\"exclude_keys\": [\"skipme\"]";
        if (c.Attach is { } attach)
        {
            using var key = AttachMacKey.Derive(f.VaultKey);
            var mac = AttachMac.Compute(key, AttachId, attach == "wrong" ? "https://auth.example.com/other" : AttachUrl);
            rules += $", \"attach_settings\": [{{\"id\": \"{AttachId}\", \"location\": \"{f.Root}/a.yaml#token_url@{c.AttachDocument}\", " +
                $"\"value_mac\": \"{mac}\"}}]";
            if (attach == "kept")
            {
                f.Machine.Ok($"Zq9-at-{i}", "ingest", "at-target");
                f.Machine.Ok("", "field", "set", "at-target", "token_url=" + OldUrl, "--by", "ops");
            }
        }
        f.Rules.WithFile("{" + rules + "}");
    }

    private const string AttachId = "0123456789abcdef";
    private const string AttachUrl = "https://auth.example.com/oauth/token";
    private const string OldUrl = "https://old.example.com/x";

    private static IEnumerable<string> Forms(string value)
    {
        if (value.Length < 4)
            yield break;
        foreach (var form in OutputRedaction.Forms(value).Where(x => x.Length >= 4))
            yield return form;
        yield return JsonEncodedText.Encode(value).ToString();
    }

    private sealed class Floors
    {
        public readonly Dictionary<string, int> Reasons = [];
        public readonly Dictionary<string, int> Reused = [];
        public readonly Dictionary<string, int> Styles = [];
        public readonly Dictionary<string, int> Positions = [];

        /// <summary>Brief B3b (#171), IA: attached, value-changed and field-kept outcomes.</summary>
        public readonly Dictionary<string, int> Attach = [];

        public static void Add(Dictionary<string, int> d, string key) => d[key] = d.GetValueOrDefault(key) + 1;
    }

    [Fact]
    public void TheRealRunCorpus_HoldsEveryInvariant()
    {
        var floors = new Floors();
        var planted = new int[5];
        for (var i = 0; i < Cases; i++)
        {
            var c = Generate(i);
            Assert.True(c.Values.Distinct().Count() == 4, $"{c.Label}: four distinct values");
            if (i % 2 == 1) planted[0]++;
            if (i % 10 == 3) planted[1]++;
            if (i % 10 == 7) planted[2]++;
            if (i % 25 == 5) planted[3]++;
            if (i % 25 == 15) planted[4]++;
            using var f = new ScanFixture();
            Plant(f, c);
            var path = Path.Combine(f.Root, "a.yaml");
            File.WriteAllBytes(path, Encoding.UTF8.GetBytes(c.Text));
            ExtractScanResult? result = null;
            // IA's last leg runs while the run's vault is open: no suggested value meets a never-suggest cause.
            IExtractVault? vault = null;
            var suggestionsClean = false;
            ExtractScan.VaultForTests = v => vault = v;
            ExtractCommand.ResultObserverForTests = r =>
            {
                result = r;
                suggestionsClean = r.Suggestions.All(s => !SettingShapes.NeverSuggest(s.Item, r.Items, r.Redaction, vault));
            };
            (int Exit, string Out, string Err) run;
            try
            {
                run = i % 2 == 0 ? f.Run("a.yaml") : f.Run("--json", "a.yaml");
            }
            finally
            {
                ExtractCommand.ResultObserverForTests = null;
                ExtractScan.VaultForTests = null;
            }
            Assert.True(suggestionsClean, $"{c.Label}: a suggestion meets a never-suggest cause");
            // Decoded as written, a BOM kept (File.ReadAllText would drop it).
            Check(f, c, run, result!, new UTF8Encoding(false).GetString(File.ReadAllBytes(path)), floors);
        }
        Assert.Equal([200, 40, 40, 16, 16], planted);
        foreach (var reason in new[] { "not-storable", "excluded-shape", "k8s-data", "marker-text", "ambiguous-number", "flow", "position", "block",
                     "key", "style-not-exact", "type-conflict", "elsewhere" })
            Assert.True(floors.Reasons.GetValueOrDefault(reason) > 0, $"floor: no {reason} item");
        Assert.True(floors.Reasons.GetValueOrDefault("type-conflict") >= 30, "floor: type-conflict at least 30");
        Assert.True(floors.Reused.GetValueOrDefault("previous") >= 30, "floor: previous at least 30");
        // PR #530 r2 (GLM M3): the consumers leg checked records that have the field.
        Assert.True(floors.Reused.GetValueOrDefault("consumers") >= 1000, $"floor: {floors.Reused.GetValueOrDefault("consumers")} records with consumers");
        foreach (var reused in new[] { "new", "run", "vault", "previous" })
            Assert.True(floors.Reused.GetValueOrDefault(reused) > 0, $"floor: no reused {reused}");
        foreach (var style in new[] { "Plain", "SingleQuoted", "DoubleQuoted" })
            Assert.True(floors.Styles.GetValueOrDefault(style) >= 5, $"floor: style {style}");
        foreach (var position in new[] { "KeyLine", "SequenceEntry", "Properties", "Flow" })
            Assert.True(floors.Positions.GetValueOrDefault(position) >= 5, $"floor: position {position}");
        // Brief B3b (#171), IA's floors (Linux and macOS: Windows plants no entry).
        if (!OperatingSystem.IsWindows())
        {
            Assert.True(floors.Attach.GetValueOrDefault("attached") >= 8, $"floor: {floors.Attach.GetValueOrDefault("attached")} attached");
            Assert.True(floors.Attach.GetValueOrDefault("value-changed") >= 4, $"floor: {floors.Attach.GetValueOrDefault("value-changed")} value-changed");
            Assert.True(floors.Attach.GetValueOrDefault("field-kept") >= 4, $"floor: {floors.Attach.GetValueOrDefault("field-kept")} field-kept");
        }
    }

    private static void Check(ScanFixture f, Case c, (int Exit, string Out, string Err) run, ExtractScanResult result, string written, Floors floors)
    {
        var label = c.Label;
        var original = c.Text;
        var items = result.Items.Where(i => i.File.Read).ToList();

        // I1: one outcome per scalar (an elsewhere item on a token whose own item isn't a conversion stands beside it).
        foreach (var group in items.Where(i => i.Scalar is not null && i.Reason is not ItemReasons.Elsewhere).GroupBy(i => i.Scalar!))
            Assert.True(group.Count() == 1, $"{label}: a scalar with two outcomes");
        foreach (var item in items.Where(i => i.Reason is ItemReasons.Elsewhere && i.Scalar is not null))
            Assert.False(items.Any(o => ReferenceEquals(o.Scalar, item.Scalar) && o.Action is ItemAction.Converted && o.Name?.Text == item.Name?.Text),
                $"{label}: an elsewhere item on its own conversion");
        foreach (var item in items)
        {
            Assert.True(item.Action is not ItemAction.None, $"{label}: an item with no action");
            Assert.True((item.Action is ItemAction.LeftInPlace) == (item.Reason is not null), $"{label}: an item's reason doesn't match its action");
            if (item.Reason is { } reason)
                Floors.Add(floors.Reasons, reason);
            if (item.Action is ItemAction.Converted && item.Reused is { } reused)
                Floors.Add(floors.Reused, reused);
            if (item.Scalar is { Style: { } style } scalar && item.Action is ItemAction.Converted or ItemAction.LeftInPlace)
            {
                Floors.Add(floors.Styles, style.ToString());
                Floors.Add(floors.Positions, scalar.Position.ToString());
            }
        }

        // I2: the markers and placeholders undone give the original text.
        var rewrite = Assert.Single(result.Rewrites);
        var undone = new StringBuilder();
        var from = 0;
        foreach (var e in rewrite.Edits.OrderBy(e => e.MarkerStart))
        {
            var inserted = e.Inserted;
            var at = e.MarkerStart - e.Inserted.IndexOf('#');
            Assert.True(string.CompareOrdinal(written, at, inserted, 0, inserted.Length) == 0, $"{label}: an inserted marker isn't where the plan put it");
            undone.Append(written, from, at - from).Append(original, e.Start, e.End - e.Start);
            from = at + inserted.Length;
        }
        undone.Append(written, from, written.Length - from);
        Assert.True(undone.ToString() == original, $"{label}: undoing the markers doesn't give the original");

        // I3: the written file filled gives the original scalars. The file's own marker-shaped lines (an earlier marker, a
        // malformed one, marker-shaped text after a value) are left in place by the run (I5 checks their spans) and set
        // aside in both texts first, so the fill sees only the run's markers.
        static string Without(string text) => string.Join("\n", text.Split('\n').Where(l =>
            !l.Contains("tswap: n:bogus", StringComparison.Ordinal) && !l.Contains("tswap: other-secret", StringComparison.Ordinal)
            && !l.Contains("# tswap: x", StringComparison.Ordinal)));
        var file = Path.Combine(f.Root, "fill.yaml");
        File.WriteAllText(file, Without(written));
        var filled = f.Machine.Ok("", "apply", file);
        var before = YamlScalarReader.Read(Without(original)).Scalars;
        var after = YamlScalarReader.Read(filled).Scalars;
        Assert.True(before.Count == after.Count, $"{label}: the fill has another number of scalars");
        for (var n = 0; n < before.Count; n++)
        {
            var (b, a) = (before[n], after[n]);
            Assert.True(b.Value == a.Value && b.Style == a.Style && b.Tag == a.Tag && b.Anchor == a.Anchor, $"{label}: scalar {n} differs after the fill");
            if (b.Style is ScannedStyle.Plain && b.Value is { } v)
                Assert.True(YamlTypes.PlainTypeOf(v) == YamlTypes.PlainTypeOf(a.Value!), $"{label}: scalar {n}'s plain type differs after the fill");
        }

        // I4 (and I7: values held in keys): no form of any value in stdout, stderr or --json; no rule name but capability-url.
        string[] values = [.. c.Values, $"Zq9-new-{c.I}-Rm7kT4pX2nB8vW", $"Zq9-flow-{c.I}", $"Zq9-pos-{c.I}", $"Zq9-seq-{c.I}", $"Zq9-block-{c.I}", $"Zq9-mt-{c.I}",
            $"Zq9-key-{c.I}", $"Zq9-dup-{c.I}", $"Zq9-sd-{c.I}", $"Zq9-k8s-{c.I}", $"Zq9-doc2-{c.I}", $"Zq9-doc3-{c.I}", "Zq9-other-secret-value",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789", $"Zq9-at-{c.I}", AttachUrl, OldUrl, "https://auth.example.com/other",
            $"Zq9-env-{c.I}", $"Zq9-envq-{c.I}", $"Zq9-envf-{c.I}"];
        foreach (var value in values)
            foreach (var form in Forms(value))
                Assert.True(!run.Out.Contains(form, StringComparison.OrdinalIgnoreCase) && !run.Err.Contains(form, StringComparison.OrdinalIgnoreCase),
                    $"{label}: output holds a form of a value");
        foreach (var rule in new[] { "rule K", "rule V", "rule F", "rule C" })
            Assert.DoesNotContain(rule, run.Out);

        // I5: every value left in place is stored (or not-storable), and its span is unchanged. PR #530 r1 (MiMo I1): the
        // value is read back through the sudo bypass's get (get prints it trimmed; a previous value is no longer the current
        // one, so only its secret's presence is checked); an elsewhere item's secret must exist.
        foreach (var item in items.Where(i => i.Action is ItemAction.LeftInPlace && i.Reason is not ItemReasons.NotStorable))
        {
            // PR #530 r2 (GLM I1): an elsewhere item names its secret too; its existence is checked (get fails otherwise).
            Assert.True(item.SecretName is not null, $"{label}: a stored item without a name");
            var stored = f.Machine.Get(item.SecretName!);
            if (item.Reason is not ItemReasons.Elsewhere)
                Assert.True(item.Previous || stored == item.StoredValue!.Trim(), $"{label}: a left-in-place value isn't the vault's value");
            if (item.Scalar is { } s)
                Assert.True(written.Contains(original[s.Start..s.End], StringComparison.Ordinal), $"{label}: a left-in-place span changed");
        }

        // I7, the consumers leg (PR #530 r1, MiMo I2): no record's consumers lines hold a form of any value.
        foreach (var record in result.Records)
        {
            var fields = JsonDocument.Parse(f.Machine.Ok("", "field", "show", record.Name, "--json")).RootElement;
            if (!fields.TryGetProperty("consumers", out var consumers))
                continue;
            Floors.Add(floors.Reused, "consumers");
            var lines = consumers.GetString()!;
            foreach (var value in values)
                foreach (var form in Forms(value))
                    Assert.True(!lines.Contains(form, StringComparison.OrdinalIgnoreCase), $"{label}: a consumers line holds a form of a value");
        }

        // IA (B3b, the design's I8): every K hit is stored unless an applied entry attaches it (or an elsewhere hit withdrew
        // it); an attached value's span is byte-identical and the value is in no record; no field is written but through
        // an entry; no suggested value meets a never-suggest cause.
        foreach (var item in items.Where(i => i.Judgement.Hits.HasFlag(RuleHits.K) && i.Judgement.Row is TableRow.None))
        {
            if (item.Action is ItemAction.Attached)
                continue;
            Assert.True(item.Stored || item.Reason is ItemReasons.Elsewhere or ItemReasons.NotStorable, $"{label}: a K hit neither stored nor attached");
        }
        var attached = items.Where(i => i.Action is ItemAction.Attached).ToList();
        foreach (var item in attached)
        {
            Assert.True(c.Attach == "right" && item.Document == c.AttachDocument && item.KeyPathText.Text == "token_url", $"{label}: an item attached without its entry");
            var s = item.Scalar!;
            Assert.True(written.Contains(original[s.Start..s.End], StringComparison.Ordinal), $"{label}: an attached span changed");
            Assert.True(InNoRecord(f, item.Value!), $"{label}: an attached value is in a record");
            Floors.Add(floors.Attach, "attached");
        }
        Assert.True((c.Attach == "right") == (attached.Count == 1), $"{label}: the right MAC didn't attach once");
        foreach (var name in f.Machine.Ok("", "names").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(l => l.Split(' ')[0]))
        {
            var report = JsonDocument.Parse(f.Machine.Ok("", "field", "show", name, "--history", "--json")).RootElement;
            if (!report.TryGetProperty("history", out var history))
                continue;
            foreach (var field in history.EnumerateObject())
                foreach (var state in field.Value.EnumerateArray())
                    if (state.TryGetProperty("by", out var by) && by.GetString() is { } text && text.StartsWith("extract:", StringComparison.Ordinal))
                        Assert.True(c.Attach == "right" && text == "extract:" + AttachId, $"{label}: a field written but through an entry");
        }
        foreach (var note in result.Notes)
            if (note.Code == "field-kept" || note.Reason == "value-changed")
                Floors.Add(floors.Attach, note.Code == "field-kept" ? "field-kept" : "value-changed");

        // I6: the exit code follows the counts.
        var expected = items.Any(i => i.Action is ItemAction.LeftInPlace) ? 3
            : items.Any(i => i.Action is ItemAction.Suspicious) || result.Files.Any(x => !x.Read) ? 2 : 0;
        Assert.True(run.Exit == expected, $"{label}: exit {run.Exit}, the counts give {expected}");
    }

    /// <summary>IA: no record holds <paramref name="value"/> (FieldSecretCheck.Holders over the vault's index, as FieldSecretCheckTests.Stored builds it).</summary>
    private static bool InNoRecord(ScanFixture f, string value)
    {
        using var keys = FingerprintKeys.Derive(f.VaultKey);
        var store = new RecordVaultStore(f.Machine.Dir, time: new FuncTimeProvider(() => ScanFixture.Now), warnings: TextWriter.Null);
        using var view = new VaultView(store, f.VaultKey, TextWriter.Null);
        return FieldSecretCheck.Holders(view.BuildIndex(keys), value).Count == 0;
    }

    [Fact]
    public void MalformedYaml_WithAnEvilValueAtTheError_IsNotRead()
    {
        using var f = new ScanFixture();
        var value = "abcdefg\u202Ehijklmno-evil";
        var path = f.Write("a.yaml", $"password: [\n{value}: ]]\n");
        var run = f.Run("a.yaml");
        Assert.Equal(2, run.Exit);
        Assert.Contains("a.yaml: not read (not valid YAML", run.Out);
        Assert.True(!run.Out.Contains(value, StringComparison.Ordinal) && !run.Err.Contains(value, StringComparison.Ordinal), "the value printed");
        Assert.Equal($"password: [\n{value}: ]]\n", File.ReadAllText(path));
    }

    [Fact]
    public void TheDepthCap_IsNotRead()
    {
        using var f = new ScanFixture();
        var deep = string.Concat(Enumerable.Range(0, 70).Select(n => new string(' ', 2 * n) + $"k{n}:\n")) + new string(' ', 140) + "password: Zq9-deep\n";
        var path = f.Write("a.yaml", deep);
        var run = f.Run("a.yaml");
        Assert.Equal(2, run.Exit);
        Assert.Contains("not read (nested deeper than 64 levels", run.Out);
        Assert.Equal(deep, File.ReadAllText(path));
    }

    [Fact]
    public void TheSameFileTwice_AndAFolderWithIt_ArePlannedOnce()
    {
        using var f = new ScanFixture();
        var path = f.Write(Path.Combine("dir", "a.yaml"), "password: Zq9-once\n");
        var run = f.Run(Path.Combine("dir", "a.yaml"), Path.Combine("dir", "a.yaml"), "dir");
        Assert.Equal(0, run.Exit);
        Assert.Contains("Summary: 1 converted (1 new", run.Out);
        Assert.Equal("password: \"\"  # tswap: a-password:plain\n", File.ReadAllText(path));
    }
}
