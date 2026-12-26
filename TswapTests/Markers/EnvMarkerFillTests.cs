using SecretLocator.Yaml;
using TswapCli;
using TswapCore;
using TswapCore.Markers;
using TswapCore.Vault;
using TswapTests.Markers;
using Xunit;
using static TswapTests.Markers.MarkerFillTests;

namespace TswapTests.Markers
{
    /// <summary>
    /// Brief B5c Task 2 (#557 finding 3), D2: the <c>env</c> placeholder (a list entry ending in '=') and its fill, through
    /// <see cref="MarkerFill.Fill"/> and <see cref="MarkerFill.FillInserted"/>. Values are compared with
    /// <c>Assert.True(a == b, label)</c>, never printed.
    /// </summary>
    public sealed class EnvMarkerFillTests
    {
        internal const string Value = "B5C-VAL-3f9a2c71";

        internal static string EnvTarget(int line, string tail) =>
            $"Line {line}: '# tswap: {tail}' must follow a list entry ending in '=' on its line (- NAME=  # tswap: {tail}); nothing was filled.";

        internal static string EnvPlain(int line, string tail, string token) =>
            $"Line {line}: '# tswap: {tail}': the value of '{token}' can't be written exactly inside this unquoted list entry, so nothing was filled. Quote the entry (- \"NAME=\"  # tswap: {tail}) to fill it double-quoted.";

        internal static string EnvSingle(int line, string tail, string token) =>
            $"Line {line}: '# tswap: {tail}': the value of '{token}' can't be written exactly inside this single-quoted list entry (no line breaks, tabs or control characters), so nothing was filled. Use double quotes (- \"NAME=\"  # tswap: {tail}).";

        private const string Marker = "  # tswap: s:env";

        private static int At(string content, string marker) => content.IndexOf(marker, StringComparison.Ordinal);

        // ---- round trip ----

        public static TheoryData<string, string, string, bool> RoundTrips()
        {
            var data = new TheoryData<string, string, string, bool>();
            foreach (var style in new[] { "plain", "single", "double" })
                foreach (var form in new[] { "block", "flow-one", "flow-last" })
                    foreach (var eol in new[] { "LF", "CRLF" })
                        foreach (var bom in new[] { false, true })
                            data.Add(style, form, eol, bom);
            return data;
        }

        private static string Entry(string style, string value) => style switch
        {
            "plain" => $"DB_PASSWORD={value}",
            "single" => $"'DB_PASSWORD={value}'",
            _ => $"\"DB_PASSWORD={value}\"",
        };

        /// <summary>The fixture with the entry holding <paramref name="value"/>, and the marker comment when <paramref name="marked"/>.</summary>
        private static string Fixture(string style, string form, string eol, bool bom, string value, bool marked)
        {
            var e = Entry(style, value);
            var m = marked ? Marker : "";
            var text = form switch
            {
                "block" => $"services:{eol}  app:{eol}    environment:{eol}      - MODE=batch{eol}      - {e}{m}{eol}x: y{eol}",
                "flow-one" => $"environment: [{e}]{m}{eol}x: y{eol}",
                _ => $"environment: [MODE=batch, {e}]{m}{eol}x: y{eol}",
            };
            return (bom ? "\uFEFF" : "") + text;
        }

        [Theory]
        [MemberData(nameof(RoundTrips))]
        public void RoundTrip_ByBytes(string style, string form, string eol, bool bom)
        {
            var name = $"{style}/{form}/{eol}/{(bom ? "bom" : "no-bom")}";
            var lineEnd = eol == "CRLF" ? "\r\n" : "\n";
            var original = Fixture(style, form, lineEnd, bom, Value, marked: false);
            var placeholder = Fixture(style, form, lineEnd, bom, "", marked: true);

            var (filled, applied) = MarkerFill.Fill(placeholder, Db(("s", S(Value))), TextWriter.Null);

            Assert.True(filled.Replace(Marker, "", StringComparison.Ordinal) == original, name);
            Assert.True(applied.Count == 1 && applied[0].Token == "s" && applied[0].Raw == Value && applied[0].Written == Value, name + ": the report row");
        }

        [Theory]
        [InlineData("a\tb\"c\\d", "block")]
        [InlineData("a\tb\"c\\d", "flow-one")]
        [InlineData("line\nbreak", "block")]
        public void RoundTrip_DoubleQuoted_ByValue(string value, string form)
        {
            var placeholder = Fixture("double", form, "\n", false, "", marked: true);

            var (filled, applied) = MarkerFill.Fill(placeholder, Db(("s", S(value))), TextWriter.Null);

            Assert.True(Values(filled).Contains("DB_PASSWORD=" + value), "the entry reads back with the value");
            Assert.True(applied[0].Written == Apply.EscapeForDoubleQuotes(value), "the written form is the escaped one");
        }

        [Fact]
        public void Single_DoublesItsQuotes()
        {
            var (filled, applied) = MarkerFill.Fill("e:\n  - 'A_PASSWORD='  # tswap: s:env\n", Db(("s", S("it's"))), TextWriter.Null);
            Assert.True(filled == "e:\n  - 'A_PASSWORD=it''s'  # tswap: s:env\n", "the single fill");
            Assert.True(applied[0].Written == "it''s", "the written form is the doubled one");
        }

        [Fact]
        public void Suffixes_Resolve()
        {
            var db = Db(("s", S("Zq9-current", previous: "Zq9-previous")));
            var (filled, _) = MarkerFill.Fill("e:\n  - A=  # tswap: s:previous:env\n", db, TextWriter.Null);
            Assert.True(filled == "e:\n  - A=Zq9-previous  # tswap: s:previous:env\n", "the previous value");
        }

        /// <summary>Every scalar value of a YAML text (MarkerYaml's comments-off read).</summary>
        internal static List<string> Values(string yaml) =>
            MarkerYaml.Read(yaml).Nodes.Where(n => n.Kind is YamlNodeKind.Scalar).Select(s => s.Value!).ToList();

        // ---- refusals ----

        public static TheoryData<string, string, string, string> Refusals => new()
        {
            // case, file, value, expected message ({0} unused: the texts hold no value)
            { "after key: \"\"", "k: \"\"  # tswap: s:env\n", Value, EnvTarget(1, "s:env") },
            { "after a mapping entry", "x:\n  - key: \"\"  # tswap: s:env\n", Value, EnvTarget(2, "s:env") },
            { "after a filled entry", "e:\n  - A=x  # tswap: s:env\n", Value, EnvTarget(2, "s:env") },
            { "after an entry with no =", "e:\n  - DB_PASSWORD  # tswap: s:env\n", Value, EnvTarget(2, "s:env") },
            { "after an anchored entry", "e:\n  - &a DB_PASSWORD=  # tswap: s:env\n", Value, EnvTarget(2, "s:env") },
            { "on a comment-only line", "e:\n  - DB_PASSWORD=\n  # tswap: s:env\n", Value, Net(3) },
            { "two markers on one flow line", "e: [A=, B=]  # tswap: s:env  # tswap: s:env\n", Value, Net(1) },
            { "plain with ' #'", "e:\n  - DB_PASSWORD=  # tswap: s:env\n", Value + " #x", EnvPlain(2, "s:env", "s") },
            { "plain flow with ','", "e: [DB_PASSWORD=]  # tswap: s:env\n", Value + ",x", EnvPlain(1, "s:env", "s") },
            { "single with a tab", "e:\n  - 'DB_PASSWORD='  # tswap: s:env\n", Value + "\tx", EnvSingle(2, "s:env", "s") },
            { "single with a line break", "e:\n  - 'DB_PASSWORD='  # tswap: s:env\n", Value + "\nx", EnvSingle(2, "s:env", "s") },
        };

        [Theory]
        [MemberData(nameof(Refusals))]
        public void Refused_WithItsText(string name, string file, string value, string expected)
        {
            _ = name;
            Refused(file, Db(("s", S(value))), expected);
        }

        [Fact]
        public void FillInserted_StyleRefusals_AreTyped()
        {
            var plain = "e:\n  - DB_PASSWORD=  # tswap: s:env\n";
            var single = "e:\n  - 'DB_PASSWORD='  # tswap: s:env\n";
            var e1 = Assert.Throws<MarkerStyleException>(() =>
                MarkerFill.FillInserted(plain, new HashSet<int> { At(plain, "#") }, Db(("s", S(Value + " #x")))));
            var e2 = Assert.Throws<MarkerStyleException>(() =>
                MarkerFill.FillInserted(single, new HashSet<int> { At(single, "#") }, Db(("s", S(Value + "\tx")))));
            Assert.Equal(EnvPlain(2, "s:env", "s"), e1.Message);
            Assert.Equal(EnvSingle(2, "s:env", "s"), e2.Message);
        }

        [Fact]
        public void FillInserted_FillsAnEnvEntry()
        {
            var content = "e:\n  - \"A_TOKEN=\"  # tswap: s:env\n";
            var filled = MarkerFill.FillInserted(content, new HashSet<int> { At(content, "#") }, Db(("s", S(Value))));
            Assert.True(filled == "e:\n  - \"A_TOKEN=" + Value + "\"  # tswap: s:env\n", "the double fill");
        }

        [Fact]
        public void Json_EnvMarker_NeedsTheJsonWord() =>
            Refused("{\"k\": \"# tswap: s:env\"}", Db(("s", S(Value))), J5("s:env", 1), "v.json");
    }

    /// <summary>Brief B5c Task 2: apply with env markers, as ApplyMarkerWordTests runs it; no value is ever printed.</summary>
    public sealed class ApplyEnvMarkerTests : IDisposable
    {
        private readonly FleetMachine _m = new("apply-env", SimulatedYubiKeyService.WithKeys(RecordVaultTestSupport.SerialA));

        public ApplyEnvMarkerTests() => RecordVaultTestSupport.InitRecordVault(_m);

        public void Dispose() => _m.Dispose();

        internal const string Compose =
            "services:\n  app:\n    environment:\n      - DB_PASSWORD=  # tswap: db:env\n      - \"API_TOKEN=\"  # tswap: tok:env\n" +
            "      - MODE=batch\n  worker:\n    environment: ['REDIS_PASSWORD=']  # tswap: redis:env\n    other: \"\"  # tswap: plainkey\n";

        [Fact]
        public void Apply_ComposeWithEnvMarkers()
        {
            _m.Ok("B5C-VAL-0a1b2c3d", "ingest", "db");
            _m.Ok("B5C-VAL-4e5f6071", "ingest", "tok");
            _m.Ok("B5C-VAL-8293a4b5", "ingest", "redis");
            _m.Ok("B5C-VAL-c6d7e8f9", "ingest", "plainkey");
            var file = _m.PathOf("docker-compose.yml");
            File.WriteAllText(file, Compose);

            var result = _m.Run("", "apply", file);

            Assert.Equal(0, result.Exit);
            var values = EnvMarkerFillTests.Values(result.Out);
            Assert.True(values.Contains("DB_PASSWORD=B5C-VAL-0a1b2c3d"), "db");
            Assert.True(values.Contains("API_TOKEN=B5C-VAL-4e5f6071"), "tok");
            Assert.True(values.Contains("REDIS_PASSWORD=B5C-VAL-8293a4b5"), "redis");
            Assert.True(values.Contains("B5C-VAL-c6d7e8f9"), "the wordless marker");
            Assert.True(values.Contains("MODE=batch"), "the other entry");
        }

        [Theory]
        [MemberData(nameof(EnvMarkerFillTests.Refusals), MemberType = typeof(EnvMarkerFillTests))]
        public void Apply_Refusal_PrintsNoValue(string name, string content, string value, string expected)
        {
            _m.Ok(value, "ingest", "s");
            var file = _m.PathOf("v.yaml");
            File.WriteAllText(file, content);

            var result = _m.Run("", "apply", file);

            Assert.True(result.Exit != 0, name + ": refused");
            Assert.True(result.Err.Contains(expected, StringComparison.Ordinal), name + ": the refusal text");
            var all = result.Out + result.Err;
            foreach (var form in new[] { value, Apply.EscapeForDoubleQuotes(value), value.Replace("'", "''"), EnvMarkerFillTests.Value })
                Assert.True(!all.Contains(form, StringComparison.Ordinal), name + ": no value printed");
            Assert.True(File.ReadAllText(file) == content, name + ": the file is unchanged");
        }
    }
}

namespace TswapTests
{
    /// <summary>Brief B5c Task 2: run's {{@file}} with env markers (the RunMarkerWordTests shape).</summary>
    public sealed partial class RunFileTokenTests
    {
        [Fact]
        public void RunFileToken_EnvMarkers_FilledAndRedacted()
        {
            IngestWith("db", "B5C-VAL-0a1b2c3d");
            IngestWith("tok", "B5C-VAL-4e5f6071");
            IngestWith("redis", "B5C-VAL-8293a4b5");
            IngestWith("plainkey", "B5C-VAL-c6d7e8f9");
            WriteFile("docker-compose.yml", ApplyEnvMarkerTests.Compose);
            string? copy = null;
            _pty.During = argv => copy = File.ReadAllText(CopyPath(argv));
            _pty.Child = _ => "db is B5C-VAL-0a1b2c3d\n";

            var (exit, _, _) = Run("run", "mytool", "-f", "{{@docker-compose.yml}}");

            Assert.Equal(0, exit);
            Assert.True(copy is not null, "the copy was written");
            var values = EnvMarkerFillTests.Values(copy!);
            Assert.True(values.Contains("DB_PASSWORD=B5C-VAL-0a1b2c3d"), "db");
            Assert.True(values.Contains("API_TOKEN=B5C-VAL-4e5f6071"), "tok");
            Assert.True(values.Contains("REDIS_PASSWORD=B5C-VAL-8293a4b5"), "redis");
            Assert.True(values.Contains("B5C-VAL-c6d7e8f9"), "the wordless marker");
            Assert.True(!_pty.Output.ToString().Contains("B5C-VAL-0a1b2c3d", StringComparison.Ordinal), "redacted");
        }

        /// <summary>
        /// Review GLM M3: a file extract wrote (the real run over Compose list entries) filled through run's {{@file}}, as
        /// the brief words it; ExtractEnvRealRunTests.RealRun_RoundTrip keeps the apply round trip. The secrets are
        /// ingested here under the names extract's markers carry (extract's own vault is the ScanFixture's).
        /// </summary>
        [Fact]
        public void RunFileToken_AnExtractWrittenEnvFile_FillsBackToTheOriginal()
        {
            var values = TswapTests.Extract.ExtractEnvRealRunTests.Values;
            var compose = TswapTests.Extract.ExtractEnvRealRunTests.Compose;
            string written;
            using (var scan = new TswapTests.Extract.ScanFixture())
            {
                var path = scan.Write("docker-compose.yml", compose);
                var run = scan.Run("docker-compose.yml");
                TswapTests.Extract.ExtractVaultTests.NoValue(run, "extract", values);
                Assert.True(run.Exit == 0, "extract exits 0");
                written = File.ReadAllText(path);
            }
            // The converted lines, in file order, hold the values in Values' order (ExtractEnvRealRunTests.Compose).
            var markers = System.Text.RegularExpressions.Regex.Matches(written, @"# tswap: ([a-z0-9_-]+)(:env|:plain)?$",
                System.Text.RegularExpressions.RegexOptions.Multiline);
            Assert.True(markers.Count == values.Length, "one marker per value");
            for (var i = 0; i < values.Length; i++)
            {
                if (markers[i].Groups[2].Value == ":plain")
                    IngestWith(markers[i].Groups[1].Value, values[i], "--field", "plain-type=str/str");
                else
                    IngestWith(markers[i].Groups[1].Value, values[i]);
            }
            Assert.True(markers.Cast<System.Text.RegularExpressions.Match>().Count(m => m.Groups[2].Value == ":env") == 4, "four env markers");
            WriteFile("docker-compose.yml", written);
            string? copy = null;
            _pty.During = argv => copy = File.ReadAllText(CopyPath(argv));
            _pty.Child = _ => "db is " + values[0] + "\n";

            var (exit, _, _) = Run("run", "mytool", "-f", "{{@docker-compose.yml}}");

            Assert.True(exit == 0, "run exits 0");
            Assert.True(copy is not null, "the copy was written");
            var cut = TswapTests.Extract.ExtractEnvRealRunTests.InsertedMarker.Replace(copy!.ReplaceLineEndings("\n"), "");
            Assert.True(TswapTests.Extract.ExtractEnvRealRunTests.Sha(cut) == TswapTests.Extract.ExtractEnvRealRunTests.Sha(compose),
                "the filled copy, markers cut out, is the original");
            Assert.True(!_pty.Output.ToString().Contains(values[0], StringComparison.Ordinal), "redacted");
        }
    }
}
