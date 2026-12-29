using System.Text;
using System.Text.Json;
using SecretLocator;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using TswapCore.Fields;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using TswapTests.Markers;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B4b (#171), Task 4: the generated invariant test for JSON real runs (design, "Tests": the same invariant for
/// JSON). A deterministic generator (a fixed seed per case, no clock) writes 400 JSON and JSONC files crossing position,
/// token, spelling, layout and the extras, plants values into a fresh vault per case through the commands the tests use,
/// runs a real extract, and checks I1-I8 and the floors. Every file is written with <c>File.WriteAllBytes</c>. Failures
/// name the case, never a value.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExtractJsonRealRunInvariantTests
{
    private const int Cases = 400;

    private static readonly string[] Numbers = ["1234", "-5", "0", "1.5", "1.0e+5", "1e5", "1E+5", "0.5e5"];
    private static readonly string[] Positions = ["member", "nested", "array", "root"];
    private static readonly string[] Spellings = ["plain", "unicode-escapes", "slash-escapes", "surrogate-pair", "mix"];
    private static readonly string[] Layouts = ["minified", "spaces", "tabs"];
    private static readonly string[] Rules = ["K", "V", "F", "C", "entropy"];
    private static readonly string[] Exclusions = ["value-exclusion", "built-in", "operator"];

    /// <summary>What a planted occurrence gives: an item (converted or left in place), a suspicious item, or nothing.</summary>
    private enum Expect { Item, Suspicious, Nothing }

    /// <summary>One generated case: its file, the values it plants, the occurrences it planted (by line), the texts I3 sets aside.</summary>
    private sealed class Case
    {
        public required int I { get; init; }
        public string Name => Jsonc ? "a.jsonc" : "a.json";
        public string Text { get; set; } = "";
        public byte[] Bytes => Encoding.UTF8.GetBytes(Text);
        public required string[] Values { get; init; }
        public List<string> Secrets { get; } = [];
        public List<(int Line, Expect Expect, string What)> Plants { get; } = [];
        public List<string> SetAside { get; } = [];
        public required string Position { get; init; }
        public required bool Number { get; init; }
        public required string Spelling { get; init; }
        public required string Layout { get; init; }
        public required bool Crlf { get; init; }
        public required bool Bom { get; init; }
        public required bool Jsonc { get; init; }
        public required bool TrailingCommas { get; init; }
        public string Label => $"case {I}";

        /// <summary>Brief B3b (#171): the attach planting's kind (right, wrong, kept), or null for none.</summary>
        public string? Attach { get; set; }

        /// <summary>Brief B3b (#171): the attach case's setting is written with <c>\/</c> escapes.</summary>
        public bool AttachEscaped { get; set; }
    }

    // ---------------------------------------------------------------- the generator

    private static string Hex(int unit, bool upper) => "\\" + "u" + unit.ToString(upper ? "X4" : "x4");

    /// <summary>
    /// A JSON string token of <paramref name="value"/> in a spelling: every UTF-16 unit that must be escaped ('"', '\',
    /// a control character, a lone surrogate) is written <c>\uXXXX</c>, whatever the spelling; the spelling decides the rest.
    /// </summary>
    private static string JsonString(string value, string spelling, bool upper)
    {
        var b = new StringBuilder("\"");
        for (var n = 0; n < value.Length; n++)
        {
            var c = value[n];
            var pair = char.IsHighSurrogate(c) && n + 1 < value.Length && char.IsLowSurrogate(value[n + 1]);
            var lone = char.IsSurrogate(c) && !pair && !(char.IsLowSurrogate(c) && n > 0 && char.IsHighSurrogate(value[n - 1]));
            var must = c is '"' or '\\' || c < ' ' || lone;
            var escape = must || spelling switch
            {
                "unicode-escapes" => true,
                "surrogate-pair" => char.IsSurrogate(c),
                "mix" => n % 2 == 0,
                _ => false,
            };
            if (escape)
                b.Append(Hex(c, upper));
            else if (c == '/' && spelling is "slash-escapes" or "mix")
                b.Append("\\/");
            else
                b.Append(c);
        }
        return b.Append('"').ToString();
    }

    private const string Alnum = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

    private static string Ghp(Random r) => "ghp_" + new string([.. Enumerable.Range(0, 36).Select(_ => "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[r.Next(36)])]);

    /// <summary>The case's subject string (B3a's first value: an evil value where it fits, else a generated one), fitted to its spelling.</summary>
    private static string Subject(int i, string spelling)
    {
        if (i % 50 == 17)
            return $"Zq9-lone-x{i}\uD800"; // a lone surrogate: JSON carries it only escaped
        var evil = EvilValues.Cases[i % EvilValues.Cases.Count].Value.TrimEnd();
        var v = evil.Length is > 0 and <= 200 && !evil.Contains('\0') && evil.Distinct().Count() > 1 && !evil.Contains("tswap", StringComparison.Ordinal)
                && UnicodeText.FindLoneSurrogate(evil) is null
            ? evil + $"-x{i}"
            : $"Zq9-first-x{i}";
        return spelling switch
        {
            "slash-escapes" when !v.Contains('/') => v + "/s",
            "surrogate-pair" when !v.Any(char.IsSurrogate) => v + "\U0001F600",
            _ => v,
        };
    }

    /// <summary>One entry of the object: a member (<c>"key": value</c>) or a comment, the plants on it, and whether it needs a line of its own.</summary>
    private sealed record Entry(string Text, bool Comment, bool OwnLine, List<(Expect Expect, string What)> Plants, string? SetAside = null);

    private static Case Generate(int i)
    {
        var r = new Random(171_400 + i);
        // A root file holds the subject alone, so the cases that plant a rotated value (i % 10 == 3) or a typed number
        // (i % 10 == 7) are never root cases: every one of them reaches its floor of 30.
        var position = i % 10 is 3 or 7 && i % 4 == 3 ? "member" : Positions[i % 4];
        var number = (i / 4) % 2 == 1;
        var spelling = Spellings[(i / 8) % 5];
        var layout = Layouts[(i / 3) % 3];
        var upper = i % 2 == 0;
        var v0 = number ? Numbers[(i / 8) % Numbers.Length] : Subject(i, spelling);
        // Brief B5f (#557), item A: values[1] and values[3] are random-looking (an entropy hit), so their repeats (the
        // marker-shaped comment naming values[1], the note and comment holding values[3]) are listed.
        string[] values = [v0, $"Zq9-prev-x{i}-Rm7kT4pX2nB8vW", (70000 + i).ToString(System.Globalization.CultureInfo.InvariantCulture), $"Zq9-four-x{i}-Rm7kT4pX2nB8vW"];
        var c = new Case
        {
            I = i, Values = values, Position = position, Number = number, Spelling = spelling, Layout = layout,
            Crlf = (i / 5) % 2 == 1, Bom = i % 6 == 5, Jsonc = (i / 7) % 2 == 1, TrailingCommas = i % 3 == 1,
        };
        var minified = layout == "minified";
        var lone = !number && UnicodeText.FindLoneSurrogate(v0) is not null;
        string S(string value) => JsonString(value, spelling, upper);
        var subjectToken = number ? v0 : S(v0);

        if (position == "root")
        {
            // The document root: the subject alone (a V value, or a capability URL for the slash spelling; a number is an
            // item only through F, when it is stored).
            var root = number ? v0 : spelling == "slash-escapes" ? $"https://ntfy.sh/zq9root{i}" : Ghp(r);
            values[0] = root;
            var head = c.Jsonc ? (minified ? "/* head */" : "// head\n") : "";
            c.Text = head + (number ? root : S(root)) + (c.Jsonc && minified ? "/* tail */" : "") + "\n";
            c.Plants.Add((head.EndsWith('\n') ? 2 : 1, !number || i % 2 == 1 ? Expect.Item : Expect.Nothing, "root"));
            Finish(c);
            return c;
        }

        var entries = new List<Entry>();
        void Member(string text, Expect expect, string what, bool ownLine = false, string? setAside = null) =>
            entries.Add(new Entry(text, false, ownLine, expect is Expect.Nothing && what == "" ? [] : [(expect, what)], setAside));
        void Plain(string text, bool ownLine = false, string? setAside = null) => entries.Add(new Entry(text, false, ownLine, [], setAside));
        void Comment(string text, Expect expect, string what, bool ownLine, string? setAside = null) =>
            entries.Add(new Entry(text, true, ownLine, expect is Expect.Nothing ? [] : [(expect, what)], setAside));

        // The subject, by position (a K key, so an item; a lone surrogate under K is not-storable, an item too).
        var comma = c.TrailingCommas ? "," : "";
        switch (position)
        {
            case "member":
                Member($"\"password\": {subjectToken}", Expect.Item, "subject");
                break;
            case "nested":
                var depth = 2 + (i / 4) % 4;
                var open = string.Concat(Enumerable.Range(1, depth - 1).Select(d => $"\"l{d}\": {{"));
                Member(open + $"\"password\": {subjectToken}{comma}" + new string('}', depth - 1), Expect.Item, "subject");
                break;
            default:
                Member($"\"password\": [{subjectToken}{comma}]", Expect.Item, "subject");
                break;
        }
        if (c.Jsonc)
            Comment("/* between */", Expect.Nothing, "", ownLine: false);
        // The same value again, plainly (reused: run, or vault).
        Member($"\"secret\": {(number ? v0 : JsonString(v0, "plain", upper))}", Expect.Item, "secret");
        Member($"\"api_key\": {S(values[1])}", Expect.Item, "api_key");
        Member($"\"pin\": {values[2]}", Expect.Item, "pin");
        Member($"\"passphrase\": {S(values[3])}", Expect.Item, "passphrase");
        // The value repeated elsewhere: in an escaped spelling inside a larger string, and in a comment.
        Member($"\"note\": {JsonString("see " + values[3], "unicode-escapes", !upper)}", Expect.Item, "note (elsewhere)");
        if (c.Jsonc)
            Comment(minified ? $"/* was {values[3]} */" : $"// was {values[3]}", Expect.Item, "comment (elsewhere)", ownLine: !minified);
        if (i % 3 == 0)
        {
            var (dupA, dupB) = ($"Zq9-dupa-x{i}", $"Zq9-dupb-x{i}");
            c.Secrets.AddRange([dupA, dupB]);
            Member($"\"token\": {S(dupA)}", Expect.Item, "duplicate a");
            Member($"\"token\": {S(dupB)}", Expect.Item, "duplicate b");
        }
        if (i % 4 == 1)
        {
            var key = Ghp(r);
            c.Secrets.Add(key);
            Member($"\"{key}\": 1", Expect.Item, "V-shaped key");
        }
        if (!minified && c.Jsonc && i % 7 is 2 or 4)
        {
            // A marker-shaped comment on a line of its own, naming a planted value when i % 7 == 2 (an elsewhere item).
            var named = i % 7 == 2 ? values[1] : "other-name";
            Comment($"// # tswap: {named}", i % 7 == 2 ? Expect.Item : Expect.Nothing, "marker-shaped comment", ownLine: true, setAside: $"# tswap: {named}");
        }
        if (!minified)
        {
            switch (i % 13)
            {
                case 0: Plain("\"old\": \"# tswap: old:json\"", ownLine: true, setAside: "# tswap: old:json"); break;
                case 1: Plain("\"bad\": \"# tswap: n:json:bogus\"", ownLine: true, setAside: "# tswap: n:json:bogus"); break;
                case 2: Plain("\"remark\": \"see # tswap: docs\"", ownLine: true, setAside: "see # tswap: docs"); break;
            }
        }
        if (i % 13 == 3)
            Plain("\"password_w\": \"# tswap: db\"", ownLine: true, setAside: "# tswap: db"); // #662: under K, a note and no item
        if (i % 6 == 0)
            Member("\"pw_password\": \"\\ud800\"", Expect.Item, "undecodable under K");
        if (i % 6 == 3)
            Member("\"blob\": \"x\\ud800y\"", Expect.Suspicious, "undecodable");
        if (i % 25 == 15)
            Member($"\"secret_long\": \"{EvilValues.LongValue(Validation.MaxIngestedLength + 1)}\"", Expect.Item, "long K value");
        if (i % 8 == 1)
        {
            var (k8s, sd) = ($"Zq9-k8s-x{i}", $"Zq9-sd-x{i}");
            c.Secrets.AddRange([k8s, sd, Convert.ToBase64String(Encoding.UTF8.GetBytes(k8s))]);
            Plain("\"kind\": \"Secret\"");
            Member($"\"data\": {{\"k\": \"{Convert.ToBase64String(Encoding.UTF8.GetBytes(k8s))}\"}}", Expect.Item, "k8s data");
            Member($"\"stringData\": {{\"s\": {S(sd)}}}", Expect.Item, "k8s stringData");
        }

        // The precedence cell: one exclusion crossed with one rule.
        var exclusion = Exclusions[i % 3];
        var rule = Rules[(i / 3) % 5];
        var cellValue = rule switch
        {
            "K" => $"Zq9-pc-x{i}",
            "V" => Ghp(r),
            "F" => values[1],
            "C" => $"https://ntfy.sh/zq9pc{i}",
            _ => new string([.. Alnum.OrderBy(_ => r.Next()).Take(24)]),
        };
        var cellKey = (exclusion, rule) switch
        {
            ("value-exclusion", "K") => "password_ve",
            ("value-exclusion", _) => "note_ve",
            ("built-in", "K") => "existing_password",
            ("built-in", _) => "existing_note",
            (_, "K") => "skipme_password",
            _ => "skipme",
        };
        if (exclusion == "value-exclusion")
            Member($"\"{cellKey}\": \"${{X}}\"", Expect.Nothing, "");
        else
        {
            if (rule is not "F")
                c.Secrets.Add(cellValue);
            Member($"\"{cellKey}\": {S(cellValue)}", CellExpect(exclusion, rule), $"cell {exclusion} x {rule}");
        }
        // Brief B3b (#171), IA: a token and a setting beside it, in one object of their own; the setting's value once.
        if (i % 20 == 9 && !OperatingSystem.IsWindows())
        {
            c.Attach = i % 40 == 9 ? "right" : i % 80 == 29 ? "wrong" : "kept";
            c.AttachEscaped = i % 80 == 49;
            var url = c.AttachEscaped ? AttachUrl.Replace("/", "\\/", StringComparison.Ordinal) : AttachUrl;
            c.Secrets.AddRange([$"Zq9-at-x{i}", AttachUrl, OldUrl, OtherUrl]);
            entries.Add(new Entry($"\"attach_case\": {{\"token\": \"Zq9-at-x{i}\", \"token_url\": \"{url}\"}}", false, false,
                [(Expect.Item, "attach token"), (Expect.Item, "attach setting")]));
        }
        Plain("\"end\": true");

        // Render.
        var indent = layout == "tabs" ? "\t" : "  ";
        var b = new StringBuilder();
        if (c.Jsonc)
            b.Append(minified ? "/* head */" : "// head\n");
        b.Append('{');
        if (!minified)
            b.Append('\n');
        for (var n = 0; n < entries.Count; n++)
        {
            var e = entries[n];
            if (minified && e.OwnLine)
                continue;
            var line = 1 + b.ToString().Count(ch => ch == '\n');
            var last = entries.Skip(n + 1).All(x => x.Comment || (minified && x.OwnLine));
            var separator = e.Comment ? "" : last ? (c.TrailingCommas ? "," : "") : ",";
            if (minified)
                b.Append(e.Text).Append(separator);
            else
                b.Append(indent).Append(e.Text).Append(separator).Append('\n');
            foreach (var (expect, what) in e.Plants)
                c.Plants.Add((line, expect, what));
            if (e.SetAside is { } aside)
                c.SetAside.Add(aside);
        }
        b.Append('}');
        if (c.Jsonc)
            b.Append(minified ? "/* tail */" : "\n// tail");
        b.Append('\n');
        c.Text = b.ToString();
        Finish(c);
        return c;
    }

    /// <summary>
    /// The precedence cells (T72b's table): a key exclusion silences K; V and F stay items (excluded-shape, stored); C
    /// converts under the built-in exclusion and is suspicious under the operator's; entropy is suspicious under either.
    /// </summary>
    private static Expect CellExpect(string exclusion, string rule) => (exclusion, rule) switch
    {
        (_, "K") => Expect.Nothing,
        (_, "V" or "F") => Expect.Item,
        ("built-in", "C") => Expect.Item,
        _ => Expect.Suspicious,
    };

    private static void Finish(Case c)
    {
        var text = c.Text;
        if (c.Crlf)
            text = text.Replace("\n", "\r\n", StringComparison.Ordinal);
        if (c.Bom)
            text = "\uFEFF" + text;
        c.Text = text;
        c.Secrets.AddRange(c.Values);
    }

    /// <summary>The case's plantings (each its own value), through the commands.</summary>
    private static void Plant(ScanFixture f, Case c)
    {
        var i = c.I;
        if (i % 2 == 1 && UnicodeText.FindLoneSurrogate(c.Values[0]) is null)
            f.Machine.Ok(c.Values[0], "ingest", "planted-current");
        if (i % 10 == 3)
        {
            f.Machine.Ok(c.Values[1], "ingest", "planted-rotated");
            f.Machine.Ok($"Zq9-rotated-to-x{i}", "ingest", "--rotate", "planted-rotated");
        }
        if (i % 10 == 7)
        {
            f.Machine.Ok(c.Values[2], "ingest", "planted-typed");
            f.Machine.Ok("", "field", "set", "planted-typed", "plain-type=str/str");
        }
        if (i % 25 == 5)
            ExtractVaultTests.SetAsideOn(f, "planted-aside", aside: c.Values[3], current: $"Zq9-aside-current-x{i}");
        // Brief B3b (#171), IA: the attach entry; a kept case's target exists already, its field set by another label.
        var rules = "\"exclude_keys\": [\"skipme\"]";
        if (c.Attach is { } attach)
        {
            using var key = AttachMacKey.Derive(f.VaultKey);
            var mac = AttachMac.Compute(key, AttachId, attach == "wrong" ? OtherUrl : AttachUrl);
            rules += $", \"attach_settings\": [{{\"id\": \"{AttachId}\", \"location\": \"{f.Root}/{c.Name}#attach_case.token_url@1\", " +
                $"\"value_mac\": \"{mac}\"}}]";
            if (attach == "kept")
            {
                f.Machine.Ok($"Zq9-at-x{i}", "ingest", "at-target");
                f.Machine.Ok("", "field", "set", "at-target", "token_url=" + OldUrl, "--by", "ops");
            }
        }
        f.Rules.WithFile("{" + rules + "}");
    }

    private const string AttachId = "0123456789abcdef";
    private const string AttachUrl = "https://auth.example.com/oauth/token";
    private const string OldUrl = "https://old.example.com/x";
    private const string OtherUrl = "https://auth.example.com/other";

    /// <summary>IA: no record holds <paramref name="value"/> (FieldSecretCheck.Holders over the vault's index, as FieldSecretCheckTests.Stored builds it).</summary>
    private static bool InNoRecord(ScanFixture f, string value)
    {
        using var keys = FingerprintKeys.Derive(f.VaultKey);
        var store = new RecordVaultStore(f.Machine.Dir, time: new FuncTimeProvider(() => ScanFixture.Now), warnings: TextWriter.Null);
        using var view = new VaultView(store, f.VaultKey, TextWriter.Null);
        return FieldSecretCheck.Holders(view.BuildIndex(keys), value).Count == 0;
    }

    // ---------------------------------------------------------------- the run and the checks

    private sealed class Floors
    {
        public readonly Dictionary<string, int> Counts = [];

        public void Add(string key) => Counts[key] = Counts.GetValueOrDefault(key) + 1;

        public int this[string key] => Counts.GetValueOrDefault(key);
    }

    [Fact]
    public void TheJsonRealRunCorpus_HoldsEveryInvariant()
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
            var path = Path.Combine(f.Root, c.Name);
            var original = c.Bytes;
            File.WriteAllBytes(path, original);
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
                run = i % 2 == 0 ? f.Run(c.Name) : f.Run("--json", c.Name);
            }
            finally
            {
                ExtractCommand.ResultObserverForTests = null;
                ExtractScan.VaultForTests = null;
            }
            Assert.True(suggestionsClean, $"{c.Label}: a suggestion meets a never-suggest cause");
            Check(f, c, run, result!, original, File.ReadAllBytes(path), floors);
        }
        Assert.Equal([200, 40, 40, 16, 16], planted);
        foreach (var position in Positions)
            Assert.True(floors["position " + position] >= 5, $"floor: position {position} converted {floors["position " + position]} times");
        foreach (var token in new[] { "string", "number" })
            Assert.True(floors["token " + token] >= 5, $"floor: token {token} converted {floors["token " + token]} times");
        foreach (var spelling in Spellings)
            Assert.True(floors["spelling " + spelling] >= 5, $"floor: spelling {spelling} converted {floors["spelling " + spelling]} times");
        foreach (var layout in Layouts.Concat(["lf", "crlf", "bom", "no-bom", "json", "jsonc", "trailing-commas"]))
            Assert.True(floors["layout " + layout] >= 5, $"floor: layout {layout} converted {floors["layout " + layout]} times");
        foreach (var reason in new[] { "not-storable", "excluded-shape", "key", "k8s-data", "type-conflict", "elsewhere" })
            Assert.True(floors["reason " + reason] > 0, $"floor: no {reason} item");
        Assert.True(floors["reason type-conflict"] >= 30, $"floor: type-conflict {floors["reason type-conflict"]}");
        Assert.True(floors["reused previous"] >= 30, $"floor: previous {floors["reused previous"]}");
        foreach (var reused in new[] { "new", "run", "vault", "previous" })
            Assert.True(floors["reused " + reused] > 0, $"floor: no reused {reused}");
        Assert.True(floors["undecodable suspicious"] > 0, "floor: no undecodable suspicious item");
        Assert.True(floors["exit 3 marker comment"] > 0, "floor: no marker-shaped comment naming a planted value");
        // Brief B3b (#171), IA's floors (Linux and macOS: Windows plants no entry).
        if (!OperatingSystem.IsWindows())
        {
            Assert.True(floors["attach attached"] >= 8, $"floor: {floors["attach attached"]} attached");
            Assert.True(floors["attach value-changed"] >= 4, $"floor: {floors["attach value-changed"]} value-changed");
            Assert.True(floors["attach field-kept"] >= 4, $"floor: {floors["attach field-kept"]} field-kept");
            Assert.True(floors["attach escaped"] >= 2, $"floor: {floors["attach escaped"]} escaped attached");
        }
    }

    /// <summary>I4's forms of a value: T72b's (every variant kind, the JSON and YAML escapings) and the JSON \uXXXX spelling in both hex cases.</summary>
    private static IEnumerable<string> Forms(string value)
    {
        if (value.Length < 4)
            yield break;
        foreach (var form in OutputRedaction.Forms(value).Where(x => x.Length >= 4))
            yield return form;
        if (UnicodeText.FindLoneSurrogate(value) is null)
            yield return JsonEncodedText.Encode(value).ToString();
        foreach (var upper in new[] { true, false })
            yield return string.Concat(value.Select(ch => Hex(ch, upper)));
    }

    private static bool Same(ReadResult before, ReadResult after)
    {
        if (before.Failure is not null || after.Failure is not null || before.Scalars.Count != after.Scalars.Count)
            return false;
        for (var n = 0; n < before.Scalars.Count; n++)
            if (before.Scalars[n].JsonType != after.Scalars[n].JsonType || !string.Equals(before.Scalars[n].Value, after.Scalars[n].Value, StringComparison.Ordinal))
                return false;
        return true;
    }

    private static void Check(ScanFixture f, Case c, (int Exit, string Out, string Err) run, ExtractScanResult result, byte[] original, byte[] written,
        Floors floors)
    {
        var label = c.Label;
        var items = result.Items.Where(i => i.File.Read).ToList();
        var writtenText = new UTF8Encoding(false).GetString(written);
        var originalText = new UTF8Encoding(false).GetString(original);

        // I1: every planted occurrence shows exactly one outcome at its line, and nothing unplanted has an item.
        var expected = c.Plants.Where(p => p.Expect is not Expect.Nothing).GroupBy(p => p.Line).ToDictionary(g => g.Key, g => g.Count());
        var actual = items.GroupBy(i => i.Line).ToDictionary(g => g.Key, g => g.Count());
        foreach (var line in expected.Keys.Union(actual.Keys).Order())
            Assert.True(expected.GetValueOrDefault(line) == actual.GetValueOrDefault(line),
                $"{label}: line {line} has {actual.GetValueOrDefault(line)} items, {expected.GetValueOrDefault(line)} planted " +
                $"({string.Join(", ", c.Plants.Where(p => p.Line == line).Select(p => p.What))}; got {string.Join(", ", items.Where(x => x.Line == line).Select(x => x.Judgement))})");
        var suspicious = c.Plants.Count(p => p.Expect is Expect.Suspicious);
        Assert.True(items.Count(x => x.Action is ItemAction.Suspicious) == suspicious, $"{label}: suspicious items differ from the planted ones");
        foreach (var group in items.Where(i => i.Scalar is not null && i.Reason is not ItemReasons.Elsewhere).GroupBy(i => i.Scalar!))
            Assert.True(group.Count() == 1, $"{label}: a scalar with two outcomes");
        foreach (var item in items)
        {
            Assert.True(item.Action is not ItemAction.None, $"{label}: an item with no action");
            Assert.True((item.Action is ItemAction.LeftInPlace) == (item.Reason is not null), $"{label}: an item's reason doesn't match its action");
            if (item.Reason is { } reason)
                floors.Add("reason " + reason);
            if (item.Action is ItemAction.Converted && item.Reused is { } reused)
                floors.Add("reused " + reused);
            if (item.Action is ItemAction.Suspicious && item.Value is null && item.Scalar is not null)
                floors.Add("undecodable suspicious");
        }
        if (c.I % 7 == 2 && c.Jsonc && c.Layout != "minified" && items.Any(x => x.Source is ItemSource.Comment && x.Reason is ItemReasons.Elsewhere))
            floors.Add("exit 3 marker comment");
        // The subject's crosses, counted when it converted.
        var subject = c.Plants.First();
        if (items.Any(x => x.Line == subject.Line && x.Action is ItemAction.Converted && x.Scalar?.JsonType is JsonTokenType.String or JsonTokenType.Number
                && (c.Position != "member" || x.Path.Segment is { Text: "password" })))
        {
            floors.Add("position " + c.Position);
            floors.Add("token " + (c.Number ? "number" : "string"));
            if (!c.Number && c.Position != "root")
                floors.Add("spelling " + c.Spelling);
            floors.Add("layout " + c.Layout);
            floors.Add("layout " + (c.Crlf ? "crlf" : "lf"));
            floors.Add("layout " + (c.Bom ? "bom" : "no-bom"));
            floors.Add("layout " + (c.Jsonc ? "jsonc" : "json"));
            if (c.TrailingCommas)
                floors.Add("layout trailing-commas");
        }

        // I2: undoing the placeholders gives the original bytes.
        var rewrite = result.Rewrites.SingleOrDefault();
        var undone = new StringBuilder();
        var from = 0;
        foreach (var e in (rewrite?.Edits ?? []).OrderBy(e => e.MarkerStart))
        {
            var placeholder = "\"# tswap: " + e.Marker + "\"";
            Assert.True(string.CompareOrdinal(writtenText, e.MarkerStart, placeholder, 0, placeholder.Length) == 0, $"{label}: a placeholder isn't where the plan put it");
            undone.Append(writtenText, from, e.MarkerStart - from).Append(originalText, e.Start, e.End - e.Start);
            from = e.MarkerStart + placeholder.Length;
        }
        undone.Append(writtenText, from, writtenText.Length - from);
        Assert.True(Encoding.UTF8.GetBytes(undone.ToString()).AsSpan().SequenceEqual(original), $"{label}: undoing the placeholders doesn't give the original bytes");

        // I3: the written file filled gives the original scalars; the file's own marker-shaped texts (left in place, I5
        // checks their spans) are set aside in both texts first, each on a line of its own.
        string Without(string text) => string.Join("\n", text.Split('\n').Where(l => !c.SetAside.Any(a => l.Contains(a, StringComparison.Ordinal))));
        var fill = Path.Combine(f.Root, "fill" + Path.GetExtension(c.Name));
        File.WriteAllBytes(fill, Encoding.UTF8.GetBytes(Without(writtenText)));
        var filled = f.Machine.Ok("", "apply", fill);
        Assert.True(Same(JsonScalarReader.Read(Encoding.UTF8.GetBytes(Without(originalText))), JsonScalarReader.Read(Encoding.UTF8.GetBytes(filled))),
            $"{label}: the fill doesn't give the original scalars");

        // I4 (and I7, values held in keys): no form of any value in stdout, stderr or --json; no rule name but capability-url.
        foreach (var value in c.Secrets.Where(v => v.Length <= 4096))
            foreach (var form in Forms(value))
                Assert.True(!run.Out.Contains(form, StringComparison.OrdinalIgnoreCase) && !run.Err.Contains(form, StringComparison.OrdinalIgnoreCase),
                    $"{label}: output holds a form of a value");
        foreach (var rule in new[] { "rule K", "rule V", "rule F", "rule C" })
            Assert.DoesNotContain(rule, run.Out);

        // I5: every value left in place is stored (or not-storable), and its span is unchanged.
        foreach (var item in items.Where(i => i.Action is ItemAction.LeftInPlace && i.Reason is not ItemReasons.NotStorable))
        {
            Assert.True(item.SecretName is not null, $"{label}: a stored item without a name");
            var stored = f.Machine.Get(item.SecretName!);
            if (item.Reason is not ItemReasons.Elsewhere)
                Assert.True(item.Previous || stored == item.StoredValue!.Trim(), $"{label}: a left-in-place value isn't the vault's value");
        }
        foreach (var item in items.Where(i => i.Action is ItemAction.LeftInPlace && i.Scalar is not null))
            Assert.True(written.AsSpan().IndexOf(original.AsSpan(item.Scalar!.Start, item.Scalar.End - item.Scalar.Start)) >= 0, $"{label}: a left-in-place span changed");

        // I7: no record's consumers lines, and no name, hold a form of any value.
        var names = f.Machine.Ok("", "names");
        foreach (var record in result.Records)
        {
            var fields = JsonDocument.Parse(f.Machine.Ok("", "field", "show", record.Name, "--json")).RootElement;
            var lines = fields.TryGetProperty("consumers", out var consumers) ? consumers.GetString()! : "";
            foreach (var value in c.Secrets.Where(v => v.Length <= 4096))
                foreach (var form in Forms(value))
                    Assert.True(!lines.Contains(form, StringComparison.OrdinalIgnoreCase) && !names.Contains(form, StringComparison.OrdinalIgnoreCase),
                        $"{label}: a consumers line or a name holds a form of a value");
        }

        // I6: the exit code follows the counts.
        var noWord = c.SetAside.Contains("# tswap: db");
        var exit = items.Any(i => i.Action is ItemAction.LeftInPlace) ? 3
            : items.Any(i => i.Action is ItemAction.Suspicious) || result.Files.Any(x => !x.Read) || noWord ? 2 : 0;
        Assert.True(result.Notes.Count(n => n.Code == ExtractNote.MarkerWithoutJson) == (noWord ? 1 : 0), $"{label}: notes on markers without json");
        Assert.True(run.Exit == exit, $"{label}: exit {run.Exit}, the counts give {exit}");

        // IA (B3b, the design's I8): every K hit is stored unless an applied entry attaches it (or an elsewhere hit withdrew
        // it); an attached value's span is byte-identical and the value is in no record; no field is written but through
        // an entry. (The never-suggest leg runs in the result observer, while the vault is open.)
        foreach (var item in items.Where(i => i.Judgement.Hits.HasFlag(RuleHits.K) && i.Judgement.Row is TableRow.None && i.Action is not ItemAction.Attached))
            Assert.True(item.Stored || item.Reason is ItemReasons.Elsewhere or ItemReasons.NotStorable, $"{label}: a K hit neither stored nor attached");
        var attached = items.Where(i => i.Action is ItemAction.Attached).ToList();
        foreach (var item in attached)
        {
            Assert.True(c.Attach == "right" && item.KeyPathText.Text == "attach_case.token_url", $"{label}: an item attached without its entry");
            var s = item.Scalar!;
            Assert.True(written.AsSpan().IndexOf(original.AsSpan(s.Start, s.End - s.Start)) >= 0, $"{label}: an attached span changed");
            Assert.True(InNoRecord(f, item.Value!), $"{label}: an attached value is in a record");
            floors.Add("attach attached");
            if (c.AttachEscaped)
                floors.Add("attach escaped");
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
                floors.Add(note.Code == "field-kept" ? "attach field-kept" : "attach value-changed");

        // I8 (B4b): v0.3.3's frozen copy refuses every written file that holds a marker.
        if (rewrite is not null)
            Assert.True(Legacy033MarkerTests.Classify(writtenText) == Legacy033Outcome.Refused, $"{label}: v0.3.3 doesn't refuse the written file");
    }

    // ---------------------------------------------------------------- also in this file

    [Fact]
    public void MalformedJson_WithAnEvilValueAtTheError_IsNotRead()
    {
        using var f = new ScanFixture();
        const string value = "abcdefg\u202Ehijklmno-evil";
        var text = "{\"password\": \"x\",\n\"token\": " + value + "}\n";
        var path = Path.Combine(f.Root, "a.json");
        File.WriteAllBytes(path, Encoding.UTF8.GetBytes(text));

        var run = f.Run("a.json");

        Assert.Equal(2, run.Exit);
        Assert.Contains("a.json: not read (not valid JSON", run.Out);
        Assert.True(!run.Out.Contains(value, StringComparison.Ordinal) && !run.Err.Contains(value, StringComparison.Ordinal), "the value printed");
        Assert.True(Encoding.UTF8.GetBytes(text).AsSpan().SequenceEqual(File.ReadAllBytes(path)), "malformed: bytes changed");
    }

    [Fact]
    public void TheDepthCap_IsNotRead()
    {
        using var f = new ScanFixture();
        var deep = string.Concat(Enumerable.Repeat("{\"k\": ", 64)) + "{\"password\": \"Zq9-deep\"}" + new string('}', 64) + "\n";
        var path = Path.Combine(f.Root, "a.json");
        File.WriteAllBytes(path, Encoding.UTF8.GetBytes(deep));

        var run = f.Run("a.json");

        Assert.Equal(2, run.Exit);
        Assert.Contains("not read (nested deeper than 64 levels", run.Out);
        Assert.True(Encoding.UTF8.GetBytes(deep).AsSpan().SequenceEqual(File.ReadAllBytes(path)), "depth cap: bytes changed");
        ExtractVaultTests.NoValue(run, "depth cap", "Zq9-deep");
    }

    [Fact]
    public void TheSameFileTwice_AndAFolderWithIt_ArePlannedOnce()
    {
        using var f = new ScanFixture();
        Directory.CreateDirectory(Path.Combine(f.Root, "dir"));
        var path = Path.Combine(f.Root, "dir", "a.json");
        File.WriteAllBytes(path, Encoding.UTF8.GetBytes("{\"password\": \"Zq9-once\"}"));

        var run = f.Run(Path.Combine("dir", "a.json"), Path.Combine("dir", "a.json"), "dir");

        Assert.Equal(0, run.Exit);
        Assert.Contains("Summary: 1 converted (1 new", run.Out);
        Assert.True(File.ReadAllText(path) == "{\"password\": \"# tswap: a-password:json\"}", "planned once");
    }
}
