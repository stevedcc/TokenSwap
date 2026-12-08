using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using TswapCore;
using TswapTests.Markers;
using TswapTests.Totp;
using Xunit;

namespace TswapTests
{
    /// <summary>
    /// Brief B4a Task 2 (#171): <c>run {{@file}}</c> with JSON markers, in-process through the fake PTY. The JSON engine
    /// reports one written form per listed spelling of a string value (D3 step 3), and run masks each of them.
    /// </summary>
    public sealed partial class RunFileTokenTests
    {
        private void WriteBytes(string relative, string content) =>
            File.WriteAllBytes(Path.Combine(_work, relative), Encoding.UTF8.GetBytes(content));

        public static TheoryData<int, int> ListedSpellings()
        {
            var data = new TheoryData<int, int>();
            for (var v = 0; v < JsonSpellingReference.Values.Length; v++)
                foreach (var number in JsonSpellingReference.DistinctNumbers(JsonSpellingReference.Values[v]))
                    data.Add(v, number);
            return data;
        }

        /// <summary>
        /// Each listed spelling of each value, printed by the child: it is masked. The spelling is computed by the test's
        /// own reference encoders (<see cref="JsonSpellingReference"/>), never by JsonMarkerFill.Spellings.
        /// </summary>
        [Theory]
        [MemberData(nameof(ListedSpellings))]
        public void Run_Json_MasksEachListedSpelling(int valueIndex, int spellingNumber)
        {
            var value = JsonSpellingReference.Values[valueIndex];
            var spellings = JsonSpellingReference.All(value);
            var printed = spellings[spellingNumber - 1];
            IngestWith("pw", value);
            WriteBytes("v.json", "{\"p\": \"# tswap: pw:json\"}");
            string? copy = null;
            _pty.During = argv => copy = File.ReadAllText(CopyPath(argv));
            _pty.Child = _ => "out: " + printed + "\n";

            var (exit, _, _) = Run("run", "mytool", "-f", "{{@v.json}}");

            var output = _pty.Output.ToString();
            Assert.Equal(0, exit);
            Assert.True(copy == "{\"p\": \"" + spellings[1] + "\"}", $"value {valueIndex}: the child got the filled JSON");
            Assert.True(output.Contains("out: [REDACTED: pw]", StringComparison.Ordinal), $"value {valueIndex}, spelling {spellingNumber}: masked");
            foreach (var spelling in spellings)
                foreach (var variant in Redaction.Variants(spelling))
                    Assert.False(output.Contains(variant, StringComparison.Ordinal),
                        $"value {valueIndex}, spelling {spellingNumber}: a listed spelling's form is in the output");
        }

        [Fact]
        public void Run_Json_Number()
        {
            IngestWith("pin", "1234", "--field", "plain-type=int/int");
            WriteBytes("v.json", "{\"pin\": \"# tswap: pin:json:plain\"}");
            string? copy = null;
            _pty.During = argv => copy = File.ReadAllText(CopyPath(argv));

            var (exit, _, _) = Run("run", "mytool", "-f", "{{@v.json}}");

            Assert.Equal(0, exit);
            Assert.True(copy == "{\"pin\": 1234}", "the child got the number");
        }

        [Fact]
        public void Run_JsonRefusal_WritesNothing()
        {
            IngestWith("pw", "hunter2-long-value");
            WriteBytes("v.json", "{\"k\": \"use # tswap: pw:json\"}");

            var (exit, _, err) = Run("run", "mytool", "-f", "{{@v.json}}");

            Assert.NotEqual(0, exit);
            Assert.Contains(JsonMarkerFillTests.JM(1), err);
            Assert.Equal(0, _pty.Starts);
            Assert.Empty(RunFolders());
        }
    }

    /// <summary>
    /// The test's own encoders for D3's eleven spellings, each written from its definition and source, independently of
    /// JsonMarkerFill.Spellings (a generic per-character escaper with one table per source).
    /// </summary>
    internal static class JsonSpellingReference
    {
        public static readonly string[] Values =
        [
            "it\"s-a-secret",
            "caf\u00E9-secret-value",
            "x\uD83D\uDE00-secret-value",
            "a<&>'=+b-secret",
            "a/b-secret-value",
        ];

        private static string Hex4(int unit, bool upper) => "\\" + "u" + unit.ToString(upper ? "X4" : "x4");

        /// <summary>Escapes each UTF-16 unit by <paramref name="escape"/> (null: the unit raw).</summary>
        private static string PerUnit(string value, Func<char, string?> escape)
        {
            var sb = new StringBuilder();
            foreach (var c in value)
                sb.Append(escape(c) ?? c.ToString());
            return sb.ToString();
        }

        private static readonly Dictionary<char, string> Short = new()
        {
            ['"'] = "\\\"", ['\\'] = "\\\\", ['\b'] = "\\b", ['\f'] = "\\f", ['\n'] = "\\n", ['\r'] = "\\r", ['\t'] = "\\t",
        };

        /// <summary>.NET's writer (Utf8JsonWriter) with an encoder: the string's inside.</summary>
        private static string Writer(string value, JavaScriptEncoder? encoder)
        {
            using var stream = new MemoryStream();
            using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Encoder = encoder }))
                writer.WriteStringValue(value);
            var json = Encoding.UTF8.GetString(stream.ToArray());
            return json[1..^1];
        }

        /// <summary>The eleven spellings, numbered 1-11 (index + 1), not deduplicated.</summary>
        public static string[] All(string value)
        {
            var dotnetDefault = Writer(value, null);
            return
            [
                // 1. The value.
                value,
                // 2. System.Text.Json, UnsafeRelaxedJsonEscaping.
                Writer(value, JavaScriptEncoder.UnsafeRelaxedJsonEscaping),
                // 3. System.Text.Json, the default encoder.
                dotnetDefault,
                // 4. 3 with each \uXXXX escape's hex lower-cased; an escaped backslash pair is matched first and kept.
                Regex.Replace(dotnetDefault, @"\\\\|\\u[0-9A-Fa-f]{4}", m => m.Value.Length == 2 ? m.Value : m.Value.ToLowerInvariant()),
                // 5, 6. CPython ensure_ascii (ESCAPE_ASCII = ([\\"]|[^\ -~]), ESCAPE_DCT), lower and upper hex.
                PerUnit(value, c => Short.TryGetValue(c, out var s) ? s : c is < ' ' or > '~' ? Hex4(c, false) : null),
                PerUnit(value, c => Short.TryGetValue(c, out var s) ? s : c is < ' ' or > '~' ? Hex4(c, true) : null),
                // 7. tswap's YAML double-quoted spelling.
                Apply.EscapeForDoubleQuotes(value),
                // 8. Go encoding/json appendString, 1.22 and later, HTML escaping on.
                PerUnit(value, c => Short.TryGetValue(c, out var s) ? s
                    : c < ' ' || c is '<' or '>' or '&' || c == (char)0x2028 || c == (char)0x2029 ? Hex4(c, false) : null),
                // 9. Go before 1.22: \b and \f as \u0008 and \u000c.
                PerUnit(value, c => c is '\b' or '\f' ? Hex4(c, false) : Short.TryGetValue(c, out var s) ? s
                    : c < ' ' || c is '<' or '>' or '&' || c == (char)0x2028 || c == (char)0x2029 ? Hex4(c, false) : null),
                // 10. PHP json_encode, default flags: '/' escaped; C0 and non-ASCII units as \uxxxx; DEL raw.
                PerUnit(value, c => c == '/' ? "\\/" : Short.TryGetValue(c, out var s) ? s : c < ' ' || c >= (char)0x80 ? Hex4(c, false) : null),
                // 11. ECMA-262 QuoteJSONString.
                PerUnit(value, c => Short.TryGetValue(c, out var s) ? s : c < ' ' ? Hex4(c, false) : null),
            ];
        }

        /// <summary>The spelling numbers (1-11) whose text is the first of its kind: the deduplicated rows.</summary>
        public static IEnumerable<int> DistinctNumbers(string value)
        {
            var all = All(value);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            for (var i = 0; i < all.Length; i++)
                if (seen.Add(all[i]))
                    yield return i + 1;
        }
    }
}

namespace TswapTests.Markers
{
    /// <summary>Brief B4a Task 2: the reference encoders agree with Task 1's table (each checked against the real encoders).</summary>
    public sealed class JsonSpellingReferenceTests
    {
        [Fact]
        public void Reference_MatchesTheTable()
        {
            foreach (var (value, expected) in JsonMarkerFillTests.SpellingTable)
            {
                var reference = JsonSpellingReference.DistinctNumbers(value).Select(n => JsonSpellingReference.All(value)[n - 1]);
                Assert.True(reference.SequenceEqual(expected), "the reference spellings equal the table's");
            }
        }
    }

    /// <summary>Brief B4a Task 2: apply and check with JSON markers, on a test vault, as ApplyMarkerWordTests runs apply.</summary>
    public sealed class JsonApplyTests : IDisposable
    {
        private readonly FleetMachine _m = new("apply-json", SimulatedYubiKeyService.WithKeys(RecordVaultTestSupport.SerialA))
        {
            // A fixed clock for the commands and the store: 2005-03-18 01:58:31 UTC, RFC 6238's 1111111111.
            Time = new FuncTimeProvider(() => DateTimeOffset.FromUnixTimeSeconds(1111111111)),
        };

        public JsonApplyTests() => RecordVaultTestSupport.InitRecordVault(_m);

        public void Dispose() => _m.Dispose();

        private string Write(string name, string content)
        {
            var file = _m.PathOf(name);
            File.WriteAllBytes(file, Encoding.UTF8.GetBytes(content));
            return file;
        }

        [Fact]
        public void Apply_Json()
        {
            _m.Ok("a\"b", "ingest", "pw");
            var file = Write("v.json", "{\"p\": \"# tswap: pw:json\", \"n\": 1}");

            var result = _m.Run("", "apply", file);

            Assert.Equal(0, result.Exit);
            Assert.True(result.Out == "{\"p\": \"a\\\"b\", \"n\": 1}", "the filled JSON on stdout");
        }

        [Fact]
        public void Totp()
        {
            _m.Ok(OtpNetContractTests.Sha1Uri, "ingest", "t");
            var file = Write("v.json", "{\"k\": \"# tswap: t:totp:json\"}");

            var result = _m.Run("", "apply", file);

            Assert.True(result.Exit == 0, "apply of a TOTP marker");
            Assert.True(result.Out == "{\"k\": \"050471\"}", "the current code as a JSON string");
        }

        [Fact]
        public void Number_NoDecryption()
        {
            _m.Ok("1234", "ingest", "pin");
            var file = Write("v.json", "{\"k\": \"# tswap: pin:json:plain\"}");
            var decrypted = 0;
            var stores = 0;
            _m.StoreOpened = store =>
            {
                stores++;
                store.ValueDecrypted = (_, _) => decrypted++;
            };

            var result = _m.Run("", "apply", file);

            _m.StoreOpened = null;
            Assert.Equal(1, result.Exit);
            Assert.Contains(MarkerFillTests.NoPlainType(1, "pin:json:plain", "pin"), result.Err);
            Assert.True(stores > 0, "the store was watched");
            Assert.Equal(0, decrypted);
        }

        [Fact]
        public void Check_Json_Unchanged()
        {
            _m.Ok("hunter2-long-value", "ingest", "pw");
            var file = Write("v.json", "{\"k\": \"# tswap: pw:json\"}");

            var result = _m.Run("", "check", file);

            Assert.Equal(0, result.Exit);
            Assert.Contains("  \u2713 pw:json (line 1)\n", result.Out.ReplaceLineEndings("\n"));
        }

        [Fact]
        public void Discarded()
        {
            using var f = new DiscardedFleet();
            f.Conflict();
            f.FoldOnB();
            var file = f.A.PathOf("v.json");
            File.WriteAllBytes(file, Encoding.UTF8.GetBytes("{\"k\": \"# tswap: " + DiscardedFleet.X + ":discarded:json\"}"));

            var result = f.A.Run("", "apply", file);

            Assert.True(result.Exit == 0, "apply of a discarded marker");
            Assert.True(result.Out == "{\"k\": \"from-a\"}", "the value set aside, as a JSON string");
        }

        [Fact]
        public void Legacy033_RefusesExtractsForms()
        {
            foreach (var m in new[] { "n:json", "n:json:plain", "n:previous:json", "n:previous:json:plain" })
            {
                Assert.Equal(Legacy033Outcome.Refused, Legacy033MarkerTests.Classify("{\"k\": \"# tswap: " + m + "\"}"));
                Assert.Equal(Legacy033Outcome.Refused,
                    Legacy033MarkerTests.Classify("{\"a\":\"# tswap: " + m + "\",\"b\":\"# tswap: " + m + "\"}"));
            }
        }
    }
}
