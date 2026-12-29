using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Agent;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Normalises an output line for the template lists: marked spans to <c>&lt;x&gt;</c>, quoted keys, reasons, digits.</summary>
internal static class TemplateForm
{
    private static readonly Regex Marked = new("\u0001[^\u0002]*\u0002", RegexOptions.CultureInvariant);
    private static readonly Regex Digits = new("[0-9]+", RegexOptions.CultureInvariant);

    public static string Of(string text)
    {
        var t = Marked.Replace(text, "<x>");
        t = Digits.Replace(t, "<n>");
        foreach (var key in ReportTemplates.QuotedKeys)
            t = t.Replace($"'{Digits.Replace(key, "<n>")}'", "'<k>'");
        foreach (var reason in ReportTemplates.AttachReasons)
            t = t.Replace(reason, "<r>");
        return t;
    }

    /// <summary>A template in the same form (its digits normalised, its holes kept).</summary>
    public static string Template(string template)
    {
        var t = Digits.Replace(template, "<n>");
        foreach (var key in ReportTemplates.QuotedKeys)
            t = t.Replace($"'{Digits.Replace(key, "<n>")}'", "'<k>'");
        foreach (var reason in ReportTemplates.AttachReasons)
            t = t.Replace(reason, "<r>");
        return t;
    }

    /// <summary>D12's exception template with its one unmarked hole.</summary>
    public static string Exception(string message) =>
        Regex.Replace(Of(message), @"internal error \([A-Za-z0-9_.]+\)", "internal error (<t>)");
}

/// <summary>
/// Brief T72b (#171), Task 8: the command-level generated invariant test over a deterministic corpus of 441 files
/// (<c>i = 0 … 440</c>, YAML for even <c>i</c>), plant kind <c>i % 9</c>, warning shares and throwing classes by
/// <c>i % 11</c>, and reason producers by <c>i % 7</c>. Failures name the file index, kind and share, never a value.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExtractInvariantTests
{
    private const string Mac = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const int Files = 441;
    private static readonly int Cases = EvilValues.Cases.Count;

    /// <summary>
    /// One planted item: its line, the action and reason D6 gives it ("none": no item may be there), its column where the
    /// writer knows it (a key-line value), whether it is a K plant not silenced (I8), and whether it is a candidate
    /// D10 must never suggest (I8's second half).
    /// </summary>
    /// <param name="Setting">Brief B5b (#557), item 1: a setting: exactly one possiblySettings entry at its line and no item
    /// there but its would-attach items (<paramref name="Action"/> is <c>setting</c>, which no item has); or, demoted (its
    /// value holds a value the file stores, e.g. an evil value <c>x</c>), exactly one converted item and no suggestion.</param>
    private sealed record Plant(int Line, string Action, string? Reason, bool OptionalAttach = false, int? Column = null, bool K = false,
        bool NeverSuggest = false, bool Setting = false);

    private sealed class CorpusFile
    {
        public required int I;
        public required bool Yaml;
        public required string Name;
        public readonly StringBuilder Text = new();
        public readonly List<Plant> Plants = [];
        public readonly List<string> S = [];
        public readonly List<string> N = [];
        public readonly List<string> HeldKeys = [];
        /// <summary>The key of this file's never-suggest candidate (its attach entry gives a never-suggest note).</summary>
        public string NeverSuggestKey = "";
        /// <summary>Names of valid markers the generator wrote beside values (D10 targets them, as items' names).</summary>
        public readonly List<string> MarkerNames = [];
        public int Line = 1;
        public string Label => $"file {I} ({(Yaml ? "YAML" : "JSON")}, kind {I % 9}, share {I % 11}, extra {I % 7})";
    }

    private static string Random(Random r, string alphabet, int n) => new(Enumerable.Range(0, n).Select(_ => alphabet[r.Next(alphabet.Length)]).ToArray());

    private const string Alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    private static string Ghp(Random r) => "ghp_" + Random(r, Alnum, 36);

    private static string Quote(string value) => "\"" + JsonEncodedText.Encode(value, System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping) + "\"";

    /// <summary>A YAML double-quoted scalar of any value (escapes for every control, format and line character).</summary>
    private static string YamlQuote(string value)
    {
        var b = new StringBuilder("\"");
        foreach (var rune in value.EnumerateRunes())
        {
            var v = rune.Value;
            if (v == '"' || v == '\\') b.Append('\\').Append((char)v);
            else if (v < 0x20 || v is 0x7F or 0x85 or 0x2028 or 0x2029 or 0xFEFF || Rune.GetUnicodeCategory(rune) is System.Globalization.UnicodeCategory.Format)
                b.Append(v <= 0xFFFF ? $"\\u{v:X4}" : $"\\U{v:X8}");
            else b.Append(rune.ToString());
        }
        return b.Append('"').ToString();
    }

    /// <summary>Appends one line (YAML) or one member (JSON, the caller writes commas) and returns its line number.</summary>
    private static int Add(CorpusFile f, string line)
    {
        var at = f.Line;
        f.Text.Append(line).Append('\n');
        f.Line += line.Count(c => c == '\n') + 1;
        return at;
    }

    private static CorpusFile Generate(int i)
    {
        var r = new Random(171_000 + i);
        var f = new CorpusFile { I = i, Yaml = i % 2 == 0, Name = $"f{i:000}" + (i % 2 == 0 ? ".yaml" : ".json") };
        var y = f.Yaml;
        var members = new List<(string Key, string Value)>();
        if (!y) Add(f, "{");
        // JSON members are written "key": value, with a trailing comma; the last member is a closing sentinel.
        int Member(string key, string valueJson, string? comment = null) =>
            Add(f, y ? $"{key}: {valueJson}{(comment is null ? "" : "  # " + comment)}" : $"{Quote(key)}: {valueJson},{(comment is null ? "" : " // " + comment)}");
        // The value's column on a Member line (PR #521 review, MiMo r1 F3): after `key: ` or `"key": `.
        int Col(string key) => (y ? key.Length : Quote(key).Length) + 3;

        // ---- the plant kind
        var kind = i % 9;
        var shape = y ? r.Next(5) : 0; // YAML: keyline, flow, block, seq, anchor
        string ShapeReason(string keyline) => shape switch { 1 => "flow", 2 => "block", 3 => "position", 4 => "position", _ => keyline };
        int Shaped(string key, string value)
        {
            if (!y) return Member(key, Quote(value));
            return shape switch
            {
                1 => Add(f, $"f{i}: {{{key}: {YamlQuote(value)}}}"),
                2 => Add(f, $"{key}: |-\n  {value}"),
                3 => Add(f, $"{key}:\n  - {YamlQuote(value)}") + 1,
                4 => Add(f, $"{key}: &a{i} {YamlQuote(value)}"),
                _ => Add(f, $"{key}: {YamlQuote(value)}"),
            };
        }
        switch (kind)
        {
            case 0:
            {
                var c = EvilValues.Cases[(i / 9) % Cases];
                var line = y ? Add(f, $"password: {YamlQuote(c.Value)}") : Member("password", Quote(c.Value));
                f.S.Add(c.Value);
                // Brief B5f (#557), item E: {{other-secret}} is one whole template action, a K-only silencer.
                // #662: in JSON a marker without the word json is a note, not an item.
                if (c.Name == "token-syntax" || (!y && c.Name == "marker-syntax"))
                {
                    f.Plants.Add(new(line, "none", null));
                    break;
                }
                f.Plants.Add(new(line, c.Name == "marker-syntax" ? "left-in-place" : "converted",
                    c.Name == "marker-syntax" ? "marker-text" : null, Column: Col("password"), K: true));
                break;
            }
            case 1:
            {
                var v = Ghp(r);
                f.S.Add(v);
                var line = Shaped("note", v);
                var reason = ShapeReason("converted");
                f.Plants.Add(new(line, reason == "converted" ? "converted" : "left-in-place", reason == "converted" ? null : reason));
                break;
            }
            case 2:
            {
                var v = Ghp(r);
                f.S.Add(v);
                f.Plants.Add(new(Shaped("existingSecret", v), "left-in-place", "excluded-shape"));
                break;
            }
            case 3:
            {
                // 24 distinct characters (16 letters, 8 digits): an entropy of log2(24) bits each, whatever the draw.
                var v = new string("ABCDEFGHJKLMNPQRSTUVWXYZ".OrderBy(_ => r.Next()).Take(16).Concat("23456789".OrderBy(_ => r.Next()))
                    .OrderBy(_ => r.Next()).ToArray());
                f.S.Add(v);
                f.Plants.Add(new(Shaped("note", v), "suspicious", null));
                break;
            }
            case 4:
            {
                var v = "https://ntfy.sh/" + Random(r, "abcdefghijk", 10);
                f.S.Add(v);
                var line = Shaped("note", v);
                var reason = ShapeReason("converted");
                f.Plants.Add(new(line, reason == "converted" ? "converted" : "left-in-place", reason == "converted" ? null : reason));
                break;
            }
            case 5:
                f.S.Add("${X}");
                f.Plants.Add(new(y ? Add(f, "password: ${X}") : Member("password", "\"${X}\""), "none", null));
                break;
            case 6:
            {
                var v = Ghp(r);
                f.S.Add(v);
                f.N.Add("vv");
                f.Plants.Add(new(Member("k6", "\"vv\"", $"old: {v}"), "suspicious", null));
                break;
            }
            case 7:
            {
                var plain = "q" + Random(r, Alnum, 11);
                var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(plain));
                f.S.Add(b64);
                f.S.Add(plain);
                f.N.Add("Secret");
                Member("kind", "\"Secret\"");
                var line = y ? Add(f, $"data:\n  a: {b64}") + 1 : Add(f, $"\"data\": {{\"a\": {Quote(b64)}}},");
                f.Plants.Add(new(line, "left-in-place", "k8s-data"));
                break;
            }
            default:
            {
                var key = Ghp(r);
                f.S.Add(key);
                f.N.Add("vv");
                f.Plants.Add(new(Member(key, "\"vv\""), "left-in-place", "key"));
                break;
            }
        }

        // ---- I4's plants beside the planted value
        var p = "q" + r.Next(10) + "v";
        f.S.Add(p);
        f.Plants.Add(new(Member("pin", Quote(p)), "converted", null, Column: Col("pin"), K: true));
        var t1 = "zt" + Random(r, "jkx", 4);
        f.S.Add(t1);
        f.HeldKeys.Add($"h{p}z_token");
        f.Plants.Add(new(Member($"h{p}z_token", Quote(t1)), "converted", null, Column: Col($"h{p}z_token"), K: true));
        var w = "w9" + Random(r, "jkqxz", 3);
        f.N.Add(w);
        Member("remark", Quote(w));
        var t2 = "zt" + Random(r, "jkx", 5);
        f.S.Add(t2);
        f.HeldKeys.Add(w);
        f.Plants.Add(new(y ? Add(f, $"{w}:\n  token: {t2}") + 1 : Add(f, $"{Quote(w)}: {{\"token\": {Quote(t2)}}},"), "converted", null, K: true));
        var t3 = "zt" + Random(r, "jkx", 6);
        f.S.Add(t3);
        f.Plants.Add(new(Member($"x{w}y_token", Quote(t3)), "converted", null, Column: Col($"x{w}y_token"), K: true));
        var a8 = "a" + Random(r, Alnum, 7);
        f.S.Add(a8);
        var t4 = "zt" + Random(r, "jkx", 7);
        f.S.Add(t4);
        f.HeldKeys.Add($"{a8}_token");
        f.Plants.Add(new(Member($"{a8}_token", Quote(t4), $"Password={a8}"), "converted", null, Column: Col($"{a8}_token"), K: true));
        f.Plants.Add(new(f.Plants[^1].Line, "suspicious", null));
        var share = i % 11;
        f.S.Add("https://a.example");
        if (y && share is 0 or > 8)
        {
            var marker = Ghp(r);
            f.S.Add(marker);
            f.Plants.Add(new(Add(f, $"token: \"\"  # tswap: {marker}"), "suspicious", null));
        }
        // Brief B5b (#557), item 1: a setting, suggested and not stored.
        f.Plants.Add(new(Member("token_url", "\"https://a.example\""), "setting", null, OptionalAttach: true, Setting: true));

        // ---- PR #521 review (GLM r1 M-3): a silenced hit (existing_pin) and a URL-password secret in a comment, each with
        // a key holding it.
        var p2 = "q" + r.Next(10) + "u";
        f.S.Add(p2);
        f.Plants.Add(new(Member("existing_pin", Quote(p2)), "none", null));
        var t5 = "zt" + Random(r, "jkx", 8);
        f.S.Add(t5);
        f.HeldKeys.Add($"k{p2}q_token");
        f.Plants.Add(new(Member($"k{p2}q_token", Quote(t5)), "converted", null, Column: Col($"k{p2}q_token"), K: true));
        var pw = "pw" + Random(r, "jkx", 4);
        f.S.Add(pw);
        f.Plants.Add(new(Add(f, (y ? "# db: " : "// db: ") + $"postgres://u:{pw}@h/db"), "suspicious", null));
        var t6 = "zt" + Random(r, "jkx", 9);
        f.S.Add(t6);
        f.HeldKeys.Add($"{pw}_token");
        f.Plants.Add(new(Member($"{pw}_token", Quote(t6)), "converted", null, Column: Col($"{pw}_token"), K: true));

        // ---- I8's second half (MiMo r1 F2, GLM r1 I-1): a candidate (a K key ending in a setting word, a setting shape)
        // under one never-suggest cause, by i % 4: the PIN-word cause twice (pin_length, otp_interval: one cause, two of its
        // words), F (it holds another planted value), and LooksRandom (and entropy).
        var (nsKey, nsValue) = (i % 4) switch
        {
            0 => ("pin_length", "6"),
            1 => ("otp_interval", "30"),
            // Brief B5g (#557), item 1: t3 (8 characters), as t1 (6) no longer revives a setting by containment.
            2 => ("token_host", $"{t3}.example.com"),
            _ => ("token_type", new string(Alnum.OrderBy(_ => r.Next()).Take(24).ToArray())),
        };
        f.S.Add(nsValue);
        f.NeverSuggestKey = nsKey;
        f.Plants.Add(new(Member(nsKey, Quote(nsValue)), "converted", null, Column: Col(nsKey), K: true, NeverSuggest: true));

        // ---- the reason producers (MiMo r11 F1, GLM r11 I-1)
        switch (i % 7)
        {
            case 0 when y:
                f.S.Add("0123");
                f.Plants.Add(new(Add(f, "pin_code: 0123"), "left-in-place", "ambiguous-number", K: true));
                break;
            case 0:
                f.Plants.Add(new(Member("pw_password", "\"\\ud800\""), "left-in-place", "not-storable", K: true));
                break;
            case 1 when y:
                f.S.Add("flowval");
                f.Plants.Add(new(Add(f, "fl: {password: flowval}"), "left-in-place", "flow", K: true));
                break;
            case 2 when y:
                f.S.Add("seqval");
                f.Plants.Add(new(Add(f, "passwords:\n  - seqval") + 1, "left-in-place", "position", K: true));
                break;
            case 3 when y:
                f.S.Add("blockval");
                f.Plants.Add(new(Add(f, "password_block: |\n  blockval"), "left-in-place", "block", K: true));
                break;
            case 4 when y:
                f.S.Add("markval");
                f.Plants.Add(new(Add(f, "m_password: markval  # tswap: old"), "left-in-place", "marker-text", K: true));
                f.MarkerNames.Add("\u0001old\u0002");
                break;
            case 5 when y:
                var longValue = new string('L', 65_537);
                f.S.Add(longValue);
                f.Plants.Add(new(Add(f, "long_password: " + longValue), "left-in-place", "not-storable", K: true));
                break;
        }
        if (!y) Add(f, "\"end\": 0\n}");
        return f;
    }

    // ---------------------------------------------------------------- the seams

    private sealed class Run : IDisposable
    {
        public readonly ScanFixture Fixture = new();
        public readonly List<RedactedText> Recorded = [];

        public Run()
        {
            OutputRedaction.MarkForTests = true;
            OutputRedaction.RecorderForTests = Recorded.Add;
            Fixture.Platform = ProcessHardening.Platform.Linux;
            Fixture.Write(".tswap/detection.json", "{\"key_words\": []}");
        }

        public void Dispose()
        {
            OutputRedaction.MarkForTests = false;
            OutputRedaction.RecorderForTests = null;
            ExtractCommand.FileFactsForTests = null;
            Fixture.Dispose();
        }
    }

    /// <summary>Sets one file's share: the probe, the operator file and the hardening.</summary>
    private static void Share(Run run, CorpusFile file)
    {
        var f = run.Fixture;
        f.Rules = new FakeRulesFileSystem();
        f.Calls = FakeNamespaceCalls.Proved();
        ExtractCommand.Harden = _ => { };
        switch (file.I % 11)
        {
            case 1:
                f.Calls = FakeNamespaceCalls.ForeignUser();
                break;
            case 2:
                f.Rules.WithFile("{}");
                f.Rules.Entries["/etc"] = f.Rules.Entries["/etc"] with { Mode = (UnixFileMode)0x1FD };
                break;
            case 3:
                f.Rules.WithFile("{\"exclude_keys\": [\"zzunused\", \"zzunused\"], \"key_words\": [\"password\"]}");
                break;
            case 4:
                ExtractCommand.Harden = warn => warn(ProcessHardening.ExtractNonDumpableWarning);
                break;
            case int when !OperatingSystem.IsWindows():
                f.Rules.WithFile($$"""
                    {"attach_settings": [
                      {"id": "0123456789abcdef", "location": "{{f.Root}}/{{file.Name}}#token_url@1", "value_mac": "{{Mac}}"},
                      {"id": "1123456789abcdef", "location": "{{f.Root}}/{{file.Name}}#{{file.NeverSuggestKey}}@1", "value_mac": "{{Mac}}"}
                    ]}
                    """);
                break;
            default:
                // A Windows host: an attach entry names a POSIX real path (D9), which no file here has; the share applies
                // an operator file without entries.
                f.Rules.WithFile("{}");
                break;
        }
    }

    private static Dictionary<string, string> Snapshot(string root) =>
        Directory.EnumerateFileSystemEntries(root, "*", SearchOption.AllDirectories)
            .ToDictionary(p => p, p => File.Exists(p) ? Convert.ToHexString(File.ReadAllBytes(p)) : "dir");

    // ---------------------------------------------------------------- the invariants

    private static readonly HashSet<string> FixedValues =
    [
        "converted", "unchanged", "not-read", "left-in-place", "suspicious", "would-attach", "attach-refused", "capability-url", "new", "run",
        "applied", "none", "ignored", "unverified", "unsupported", "url", "number", "boolean", "identifier", "host", "kubernetes-type",
        "not-storable", "excluded-shape", "k8s-data", "marker-text", "ambiguous-number", "flow", "position", "block", "key",
        "not-in-file", "not-a-setting-key", "never-suggest", "no-shape", "no-target",
        // Brief B5d (#557), decision 5: an attach entry at a suggestion --convert stores.
        "convert-option",
        "git-folder", "symlink", "excluded", "unreadable", "crash-temporary", "helm-template", "config-like", "unsupported-type",
        "hard-link", "not-owner", "read-only", "too-large", "not-utf8", "parse-error", "too-deep", "internal-error",
        // Brief B3a (owner-sanctioned 2026-12-07): what a dry run can now print.
        "vault", "previous", "style-not-exact", "type-conflict", "elsewhere", "consumers-skipped",
        "marker-without-json", // #662
        "line-break", // #534: a consumers-skipped note's reason
        // Brief B3a (owner-sanctioned 2026-12-07, round 5): the outcome notes' codes and their copies' keys.
        "backup-left", "original-at-backup", "replace-unknown", "temporary-left", "group-not-kept", "mode-not-kept",
        "target", "temporary", "backup",
    ];

    private static readonly Dictionary<string, string[]> Properties = new()
    {
        ["report"] = ["dryRun", "gitWorkTree", "operatorRules", "operatorRulesReason", "files", "items", "notes", "possiblySettings", "summary"],
        ["files"] = ["path", "status", "reason", "line", "column"],
        // Brief B5f (#557), item A: an elsewhere item's repeats, its value's number of repeats in its file.
        ["items"] = ["path", "line", "column", "keyPath", "document", "duplicate", "action", "cause", "name", "reused", "reason", "field", "repeats"],
        // Brief B3a (owner-sanctioned 2026-12-07, round 2): name, carried by consumers-skipped.
        // Brief B3a (owner-sanctioned 2026-12-07, round 5): copies, carried by the outcome notes.
        ["notes"] = ["code", "path", "line", "keyPath", "document", "duplicate", "reason", "name", "copies"],
        // Brief B5d (#557), decision 1: each suggestion's ID and the option that would store it.
        ["possiblySettings"] = ["path", "line", "keyPath", "document", "duplicate", "name", "shape", "rule", "ruleNote", "id", "convert"],
        ["summary"] = ["converted", "new", "reused", "leftInPlace", "notStored", "suspicious", "filesRead", "filesNotRead", "otherFilesNotRead"],
    };

    private static readonly string[] Marked = ["path", "keyPath", "name", "field"];

    /// <summary>A note's reason; a consumers-skipped note has none (D6) but for a line break (#534), so it is read with TryGetProperty.</summary>
    private static string? Reason(JsonElement note) => note.TryGetProperty("reason", out var r) ? r.GetString() : null;

    private static bool WhollyMarked(string s) => s.Length >= 2 && s[0] == '\u0001' && s[^1] == '\u0002' && s.IndexOf('\u0002') == s.Length - 1;

    /// <summary>I4 (c) over --json: exactly D11's properties, file-derived strings wholly marked, the rest fixed values.</summary>
    private static void CheckJson(JsonElement report, string label)
    {
        void Props(JsonElement e, string kind)
        {
            foreach (var p in e.EnumerateObject())
            {
                Assert.True(Properties[kind].Contains(p.Name), $"{label}: {kind} has a property D11 doesn't name");
                if (p.Value.ValueKind is not JsonValueKind.String)
                    continue;
                var s = p.Value.GetString()!;
                if (Marked.Contains(p.Name))
                    Assert.True(WhollyMarked(s), $"{label}: {kind}.{p.Name} isn't wholly marked");
                else if (p.Name == "rule")
                    Assert.True(Regex.IsMatch(s, "\\Asudo tswap extract rule add attach-setting '\u0001[^\u0002]*\u0002'\\z"), $"{label}: a rule isn't marked");
                else if (p.Name == "ruleNote")
                    Assert.True(RuleNotes.Contains(TemplateForm.Of(s)), $"{label}: ruleNote isn't fixed text");
                else if (p.Name == "id")
                    Assert.True(Regex.IsMatch(s, "\\As-(?:[0-9a-f]{4}|[0-9a-f]{8}|[0-9a-f]{16}|[0-9a-f]{64})\\z"), $"{label}: an id isn't a generated ID");
                else if (p.Name == "convert")
                    Assert.True(Regex.IsMatch(s, "\\A--convert s-(?:[0-9a-f]{4}|[0-9a-f]{8}|[0-9a-f]{16}|[0-9a-f]{64})\\z"), $"{label}: a convert isn't the option");
                else if (p.Name == "operatorRulesReason")
                    Assert.True(RulesReasons.Contains(TemplateForm.Of(s)), $"{label}: operatorRulesReason isn't fixed text");
                else
                    Assert.True(FixedValues.Contains(s), $"{label}: {kind}.{p.Name} isn't one of D11's values");
            }
        }
        Props(report, "report");
        foreach (var kind in new[] { "files", "items", "notes", "possiblySettings" })
            foreach (var e in report.GetProperty(kind).EnumerateArray())
                Props(e, kind);
        Props(report.GetProperty("summary"), "summary");
    }

    /// <summary>A form of a member as it could be printed: its forms, the written token and JSON's encodings.</summary>
    private static IEnumerable<string> PrintedForms(string member)
    {
        foreach (var form in OutputRedaction.Forms(member))
            yield return form;
        yield return JsonEncodedText.Encode(member).ToString();
        yield return JsonEncodedText.Encode(member, System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping).ToString();
    }

    private static readonly HashSet<string> Generated = ["[key]", "[complex]", "[alias]", "key", "x", "(comment)", "(root)"];

    /// <summary>I4 (a) and (b) over every recorded RedactedText's file-derived parts.</summary>
    private static void CheckRecorded(IEnumerable<RedactedText> recorded, CorpusFile file, string label)
    {
        var oracle = new OutputRedaction(file.S, file.N);
        foreach (var text in recorded)
            foreach (var part in text.Parts.Where(p => p.Kind is RedactedPartKind.File))
            {
                Assert.False(oracle.Matches(part.Text), $"{label}: a recorded component holds a member under D7's comparisons");
                foreach (var member in file.S.Where(m => m.Length >= 4))
                    foreach (var form in PrintedForms(member).Where(x => x.Length >= 4))
                        Assert.False(part.Text.Contains(form, StringComparison.OrdinalIgnoreCase), $"{label}: a recorded component holds an S form");
            }
    }

    private static readonly HashSet<string> RulesReasons = ReportTemplates.RulesReasons().Select(TemplateForm.Template).ToHashSet();

    private static readonly HashSet<string> RuleNotes = ReportTemplates.RulesReasons().Select(ReportTemplates.NotAppliedHere)
        .Append(ReportTemplates.MacOsNote).Append(ReportTemplates.NoRuleNote).Append(ReportTemplates.NoTargetNote).Select(TemplateForm.Template).ToHashSet();

    /// <summary>
    /// Round 1 (MiMo M1): IDs widened past 16 (to the whole hash, 64 hex: two suggestions equal in their first 8 bytes)
    /// pass the --json invariant too.
    /// </summary>
    [Fact]
    public void IdsWidenedTo64_PassTheJsonInvariant()
    {
        using var run = new Run();
        var f = run.Fixture;
        f.Write("a.yaml", ConvertTests.Chart);
        SuggestionIds.HashForTests = ConvertTests.Collide([0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89], "token_url", "token_ttl");
        try
        {
            var (_, json, _) = f.Run("--dry-run", "--json", "a.yaml");
            var report = JsonDocument.Parse(json).RootElement;
            var ids = report.GetProperty("possiblySettings").EnumerateArray().Select(x => x.GetProperty("id").GetString()!).ToList();
            Assert.True(ids.Count(id => id.Length == 66) == 2, "not two widened to 64");
            CheckJson(report, "widened to 64");
        }
        finally
        {
            SuggestionIds.HashForTests = null;
        }
    }

    [Fact]
    public void TheCorpus_HoldsEveryInvariant()
    {
        var templates = ReportTemplates.Lines.Select(TemplateForm.Template).ToHashSet();
        var stderrTemplates = ReportTemplates.StderrLines.Select(TemplateForm.Template).ToHashSet();
        var exceptionTemplates = ReportTemplates.ExceptionLines.Select(TemplateForm.Template).ToHashSet();
        var kinds = new int[9];
        var cases = new HashSet<string>();
        var reasons = new HashSet<string>();
        var actions = new HashSet<string>();
        var stderrKinds = new HashSet<string>();
        var exceptionKinds = new HashSet<string>();
        var scanned = 0;
        var neverSuggestNotes = 0;
        var wouldAttach = 0;
        var suggestions = 0;
        var shares = new int[11];
        var pairs = new Dictionary<(int, int), int>();
        using var run = new Run();
        var f = run.Fixture;
        for (var i = 0; i < Files; i++)
        {
            var file = Generate(i);
            var label = file.Label;
            f.Write(file.Name, file.Text.ToString());
            Share(run, file);
            var cls = i % 11 - 4;
            if (cls is >= 1 and <= 4 && i == 4 + cls)
            {
                Throwing(run, file, cls, exceptionTemplates, stderrTemplates, exceptionKinds);
                File.Delete(Path.Combine(f.Root, file.Name));
                continue;
            }
            scanned++;
            kinds[i % 9]++;
            shares[i % 11]++;
            pairs[(i % 9, i % 11)] = pairs.GetValueOrDefault((i % 9, i % 11)) + 1;
            if (i % 9 == 0)
                cases.Add(EvilValues.Cases[(i / 9) % Cases].Name);
            var before = Snapshot(f.Root);
            run.Recorded.Clear();
            var (exit, stdout, stderr) = f.Run("--dry-run", file.Name);
            var (jsonExit, json, jsonErr) = f.Run("--dry-run", "--json", file.Name);
            Assert.True(before.SequenceEqual(Snapshot(f.Root)), $"{label}: the run wrote something");
            Assert.Equal(exit, jsonExit);

            // I4 (c): every stdout and stderr line is a template.
            foreach (var line in stdout.TrimEnd('\n').Split('\n'))
                Assert.True(templates.Contains(TemplateForm.Of(line)), $"{label}: a stdout line is no template: {TemplateForm.Of(line).Replace("\u0001", "").Length} chars");
            foreach (var line in (stderr + jsonErr).Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var form = TemplateForm.Of(line);
                Assert.True(stderrTemplates.Contains(form), $"{label}: a stderr line is no template");
                stderrKinds.Add(form.StartsWith("Warning: tswap's operator", StringComparison.Ordinal) ? "r5"
                    : form.Contains("is ignored:") ? "ignored" : form.Contains("repeats") ? "duplicate" : form.Contains("built in") ? "builtin" : "hardening");
            }
            var report = JsonDocument.Parse(json).RootElement;
            CheckJson(report, label);
            CheckRecorded(run.Recorded, file, label);

            // I1: exactly the planted items, at their lines.
            var items = report.GetProperty("items").EnumerateArray().ToList();
            foreach (var item in items)
            {
                var line = item.GetProperty("line").GetInt32();
                var action = item.GetProperty("action").GetString()!;
                var reason = item.TryGetProperty("reason", out var rr) ? rr.GetString() : null;
                if (action == "would-attach")
                {
                    Assert.True(file.Plants.Any(p => p.Line == line && p.OptionalAttach), $"{label}: a would-attach item at an unplanted line");
                    continue;
                }
                Assert.True(file.Plants.Any(p => p.Line == line && (p.Action == action || (p.Setting && action == "converted")) && p.Reason == reason),
                    $"{label}: an item at line {line} ({action}, {reason ?? "no reason"}) is no planted outcome");
                reasons.Add((file.Yaml ? "yaml:" : "json:") + (reason ?? action));
                actions.Add((file.Yaml ? "yaml:" : "json:") + action);
            }
            // Brief B5b (#557), item 1: a setting plant is one suggestion at its line, and no item there but would-attach.
            var settingLines = report.GetProperty("possiblySettings").EnumerateArray().Select(x => x.GetProperty("line").GetInt32()).ToList();
            foreach (var plant in file.Plants.Where(p => p.Setting))
            {
                var suggested = settingLines.Count(l => l == plant.Line);
                var demoted = items.Count(x => x.GetProperty("line").GetInt32() == plant.Line && x.GetProperty("action").GetString() == "converted"
                    && x.TryGetProperty("name", out _));
                Assert.True((suggested, demoted) is (1, 0) or (0, 1), $"{label}: the setting plant at line {plant.Line} is neither one suggestion nor one demoted item");
                Assert.DoesNotContain(items, x => x.GetProperty("line").GetInt32() == plant.Line
                    && x.GetProperty("action").GetString() is not ("would-attach" or "converted"));
                Assert.True(demoted == 0 || !items.Any(x => x.GetProperty("line").GetInt32() == plant.Line && x.GetProperty("action").GetString() == "would-attach"),
                    $"{label}: a demoted setting plant at line {plant.Line} has a would-attach item");
            }
            foreach (var plant in file.Plants.Where(p => p.Action != "none" && !p.Setting))
                Assert.True(items.Count(x => x.GetProperty("line").GetInt32() == plant.Line && x.GetProperty("action").GetString() == plant.Action
                    && (x.TryGetProperty("reason", out var r) ? r.GetString() : null) == plant.Reason) == 1,
                    $"{label}: the plant at line {plant.Line} ({plant.Action}) isn't exactly one item");
            foreach (var plant in file.Plants.Where(p => p.Action == "none"))
                Assert.DoesNotContain(items, x => x.GetProperty("line").GetInt32() == plant.Line);

            // I1's column, where the writer knows it (PR #521 review, MiMo r1 F3).
            foreach (var plant in file.Plants.Where(p => p.Column is not null))
                Assert.True(items.Any(x => x.GetProperty("line").GetInt32() == plant.Line && x.GetProperty("column").GetInt32() == plant.Column
                    && x.GetProperty("action").GetString() == plant.Action), $"{label}: the plant at line {plant.Line} isn't at column {plant.Column}");

            // I8 (vault-free), first half: every K plant not silenced is an item that would be stored. A `not-storable` K
            // plant (a JSON string tswap can't decode, a value over 65,536 characters) counts as meeting it: D6 puts it
            // first among the left-in-place outcomes because no write can hold it, so it is an item (reported, exit 3)
            // that is "would be stored" in every respect but the store itself; I1 pins that only the planted
            // not-storable producers take that reason.
            foreach (var plant in file.Plants.Where(p => p.K))
            {
                var at = items.Where(x => x.GetProperty("line").GetInt32() == plant.Line && x.GetProperty("action").GetString() != "would-attach"
                    && x.GetProperty("action").GetString() != "suspicious").ToList();
                Assert.True(at.Count >= 1, $"{label}: the K plant at line {plant.Line} is no item");
                foreach (var x in at)
                {
                    var action = x.GetProperty("action").GetString();
                    var reason = x.TryGetProperty("reason", out var rr) ? rr.GetString() : null;
                    Assert.True(action == "converted" || (action == "left-in-place" && (reason != "not-storable" || plant.Reason == "not-storable")),
                        $"{label}: the K plant at line {plant.Line} wouldn't be stored ({action}, {reason ?? "no reason"})");
                    Assert.True(x.TryGetProperty("name", out _) || reason == "not-storable", $"{label}: the stored K plant at line {plant.Line} has no name");
                }
            }

            // I8, second half: no suggested value meets a never-suggest cause. Suggestions sit only at the candidate the
            // generator made suggestible; the never-suggest candidate is never one, and its attach entry (default share)
            // gives a never-suggest note and no would-attach item. Would-attach items name distinct stored items of the file.
            var suggestible = file.Plants.Where(p => p.OptionalAttach).Select(p => p.Line).ToHashSet();
            var neverLine = file.Plants.Single(p => p.NeverSuggest).Line;
            foreach (var setting in report.GetProperty("possiblySettings").EnumerateArray())
                Assert.True(suggestible.Contains(setting.GetProperty("line").GetInt32()),
                    $"{label}: a suggestion at line {setting.GetProperty("line").GetInt32()}, which meets a never-suggest cause or is no candidate");
            Assert.DoesNotContain(items, x => x.GetProperty("action").GetString() == "would-attach" && x.GetProperty("line").GetInt32() == neverLine);
            // Every file that isn't in a warning share (1-4) takes the default share, whose operator file holds the entry.
            if (i % 11 is 0 or >= 5 && !OperatingSystem.IsWindows())
                Assert.True(report.GetProperty("notes").EnumerateArray().Any(n => n.GetProperty("line").GetInt32() == neverLine
                    && Reason(n) == "never-suggest"), $"{label}: the never-suggest candidate's entry gives no never-suggest note");
            var storedNames = items.Where(x => x.GetProperty("action").GetString() != "would-attach" && x.TryGetProperty("name", out _))
                .Select(x => x.GetProperty("name").GetString()).ToHashSet();
            var attachNames = items.Where(x => x.GetProperty("action").GetString() == "would-attach").Select(x => x.GetProperty("name").GetString()).ToList();
            Assert.True(attachNames.Distinct().Count() == attachNames.Count, $"{label}: two would-attach items for one target");
            Assert.True(attachNames.All(n => storedNames.Contains(n) || file.MarkerNames.Contains(n!)), $"{label}: a would-attach item names no stored item or valid marker of the file");
            wouldAttach += attachNames.Count;
            neverSuggestNotes += report.GetProperty("notes").EnumerateArray().Count(n => Reason(n) == "never-suggest");
            suggestions += report.GetProperty("possiblySettings").GetArrayLength();

            // I6: the exit code from the counts.
            var s = report.GetProperty("summary");
            var expected = s.GetProperty("leftInPlace").GetInt32() > 0 ? 3
                : s.GetProperty("suspicious").GetInt32() > 0 || s.GetProperty("filesNotRead").GetInt32() > 0
                  || report.GetProperty("operatorRules").GetString() is "ignored" or "unverified" ? 2 : 0;
            Assert.True(expected == exit, $"{label}: exit {exit}, the counts say {expected}");

            // I7: no raw held key as a key-path segment or a name part.
            foreach (var item in items)
            {
                var segments = item.GetProperty("keyPath").GetString()!.Trim('\u0001', '\u0002').Split('.');
                var parts = item.TryGetProperty("name", out var nm) ? nm.GetString()!.Trim('\u0001', '\u0002').Split('-') : [];
                foreach (var key in file.HeldKeys)
                {
                    Assert.False(segments.Contains(key), $"{label}: a key holding a value is printed raw");
                    Assert.False(parts.Contains(OutputRedaction.NameForm(key)), $"{label}: a name holds a key holding a value");
                }
            }
        }
        // The brief's numbers, checked (PR #521 review, MiMo r1 F4). The corpus is 9 kinds x 49 cases: a 50th EvilValues
        // case must grow it (GLM r11 M-5), so this fails first.
        Assert.True(Cases == 49, $"EvilValues.Cases has {Cases} cases; the corpus (441 = 9 x 49 files) must grow with it");
        Assert.Equal([49, 49, 49, 49, 49, 48, 48, 48, 48], kinds);
        // Residue 0 holds 41 files; residues 5-8 each lost their first file to a throwing class.
        Assert.Equal([41, 40, 40, 40, 40, 39, 39, 39, 39, 40, 40], shares);
        Assert.Equal(99, pairs.Count);
        Assert.All(pairs.Values, n => Assert.InRange(n, 4, 5));
        Assert.Equal(Cases, cases.Count);
        Assert.True(((neverSuggestNotes > 0 && wouldAttach > 0) || OperatingSystem.IsWindows()) && suggestions > 0, $"I8's floors: {neverSuggestNotes} never-suggest notes, {wouldAttach} would-attach items, {suggestions} suggestions");
        foreach (var reason in new[] { "not-storable", "excluded-shape", "k8s-data", "marker-text", "ambiguous-number", "flow", "position", "block", "key" })
            Assert.True(reasons.Contains("yaml:" + reason), $"no YAML item with reason {reason}");
        foreach (var reason in new[] { "not-storable", "excluded-shape", "k8s-data", "key" })
            Assert.True(reasons.Contains("json:" + reason), $"no JSON item with reason {reason}");
        foreach (var action in new[] { "converted", "left-in-place", "suspicious" })
            Assert.True(actions.Contains("yaml:" + action) && actions.Contains("json:" + action), $"action {action} missing in a format");
        Assert.True(stderrKinds.SetEquals(["r5", "ignored", "duplicate", "builtin", "hardening"]), $"stderr kinds: {string.Join(", ", stderrKinds)}");
        Assert.True(exceptionKinds.SetEquals(["operator-property", "repository-property", "missing", "internal"]),
            $"exception kinds: {string.Join(", ", exceptionKinds)}");
        Assert.Equal(437, scanned);
    }

    /// <summary>Throwing class <paramref name="cls"/> (1-4): Dispatch, a TswapException with exit 1, empty stdout, templates, no value.</summary>
    private static void Throwing(Run run, CorpusFile file, int cls, HashSet<string> exceptionTemplates, HashSet<string> stderrTemplates,
        HashSet<string> kinds)
    {
        var f = run.Fixture;
        var label = file.Label + $" class {cls}";
        string[] args = ["extract", "--dry-run", file.Name];
        string? hostile = null;
        var repository = Path.Combine(f.Root, ".tswap", "detection.json");
        switch (cls)
        {
            case 1:
                hostile = EvilValues.Cases[0].Value;
                f.Rules.WithFile("{" + Quote(hostile) + ": []}");
                kinds.Add("operator-property");
                break;
            case 2:
                hostile = EvilValues.Cases[1].Value;
                File.WriteAllText(repository, "{" + Quote(hostile) + ": []}");
                kinds.Add("repository-property");
                break;
            case 3:
                args = ["extract", "--dry-run", file.Name, "nosuch-" + file.I + ".yaml"];
                kinds.Add("missing");
                break;
            default:
                hostile = "TSWAP-PLANTED-" + EvilValues.Get("all-shell-characters").Value;
                var message = hostile;
                ExtractCommand.FileFactsForTests = new Throwing_(message);
                kinds.Add("internal");
                break;
        }
        var before = Snapshot(f.Root).Where(kv => kv.Key != repository).ToDictionary();
        using var seams = new RulesSeams(RulesSeams.Fake(f.Rules, ProcessHardening.Platform.Linux), f.Calls);
        var console = new FakeConsole("");
        TswapException? error = null;
        try
        {
            CommandRegistry.Dispatch(f.Machine.Context(console, args) with { ElevationLookup = () => false }, args);
        }
        catch (TswapException ex)
        {
            error = ex;
        }
        finally
        {
            ExtractCommand.FileFactsForTests = null;
            if (cls == 2)
                File.WriteAllText(repository, "{\"key_words\": []}");
        }
        Assert.True(error is { ExitCode: 1 }, $"{label}: no TswapException with exit 1");
        Assert.True(console.OutText == "", $"{label}: stdout isn't empty");
        foreach (var line in console.ErrorText.ReplaceLineEndings("\n").Split('\n', StringSplitOptions.RemoveEmptyEntries))
            Assert.True(stderrTemplates.Contains(TemplateForm.Of(line)), $"{label}: a stderr line is no template");
        Assert.True(exceptionTemplates.Contains(TemplateForm.Exception(error!.Message)), $"{label}: the message is no ExceptionLines template");
        Assert.True(before.SequenceEqual(Snapshot(f.Root).Where(kv => kv.Key != repository).ToDictionary()), $"{label}: something was written");
        foreach (var secret in new[] { hostile }.Concat(file.S.Where(v => v.Length >= 4)).Where(v => v is not null))
        {
            Assert.False(error.Message.Contains(secret!, StringComparison.Ordinal), $"{label}: the message holds a planted text");
            Assert.False(console.ErrorText.Contains(secret!, StringComparison.Ordinal), $"{label}: stderr holds a planted text");
        }
    }

    private sealed class Throwing_(string message) : IExtractFileFacts
    {
        public long? LinkCount(string path) => throw new InvalidOperationException(message);
        public uint? Owner(string path) => throw new InvalidOperationException(message);
        public uint EffectiveUid => 0;
        public UnixFileMode? Mode(string path) => throw new InvalidOperationException(message);
        public bool IsReadOnlyAttribute(string path) => throw new InvalidOperationException(message);
        public bool IsLink(string path) => throw new InvalidOperationException(message);
        public ExtractEntryType? EntryType(string path) => throw new InvalidOperationException(message);
        public string? RealPath(string path) => throw new InvalidOperationException(message);
        public Stream OpenRead(string path) => throw new InvalidOperationException(message);
    }
}
