using System.Text;
using System.Text.Json;
using TswapCore;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// #500: <c>tocomment</c> on JSON-family files: whole string values become <c>"# tswap: NAME:json"</c>, which <c>apply</c>
/// fills back; anything else is left and reported; a file the fill would refuse is left unchanged. And the refusals of
/// the formats that aren't on the list.
/// </summary>
public sealed class ToCommentJsonTests : IDisposable
{
    private const string A = "Aaaaaaaaaaaaaaaaaaaa1";
    private const string Hard = "q\"uo\\te/é\n\tsecond line";
    private const string Pin = "4711";
    private const string Left =
        "was left in place: it is not a whole JSON string value (it is a property name, part of a longer string, a number, in a " +
        "comment, or encoded). If it is the secret there, move it out by hand.\n";

    private readonly FleetMachine _m;

    public ToCommentJsonTests()
    {
        _m = new FleetMachine("tocomment-json", SimulatedYubiKeyService.WithKeys(SerialA));
        InitRecordVault(_m);
        _m.Ok(A, "ingest", "pw");
        _m.Ok(Hard, "ingest", "hard");
        _m.Ok(Pin, "ingest", "pin");
        _m.Keys.Challenges.Clear();
    }

    public void Dispose() => _m.Dispose();

    private (string Path, int Exit, string Err) Run(string name, string content, params string[] options)
    {
        var path = _m.PathOf(name);
        File.WriteAllText(path, content);
        var (exit, stdout, stderr) = _m.Run("", ["tocomment", path, .. options]);
        Assert.Equal("", stdout);
        Assert.DoesNotContain(A, stderr);
        Assert.DoesNotContain("second line", stderr);
        return (path, exit, stderr.ReplaceLineEndings("\n"));
    }

    private string Filled(string path) => _m.Ok("", "apply", path);

    private static string LeftOn(int line, string token) => $"Warning: line {line}: the value of '{token}' (or an encoded form of it) " + Left;

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    [InlineData("\r")]
    public void AWholeStringValue_BecomesAMarker_ThatApplyFillsBack(string eol)
    {
        var content = $"{{ // kept{eol}  \"password\": \"{A}\", {eol}  \"n\": [1, \"{A}\", ],{eol}}}{eol}";
        var (path, exit, stderr) = Run("a.json", content);

        Assert.Equal(0, exit);
        Assert.Equal(content.Replace(A, "# tswap: pw:json"), File.ReadAllText(path));
        Assert.Contains("  line 2:\n  -   \"password\": \"[REDACTED: pw]\", \n  +   \"password\": \"# tswap: pw:json\", \n", stderr);
        Assert.EndsWith("\n✓ 2 line(s) updated in " + path + "\n", stderr);
        Assert.DoesNotContain("Warning", stderr);
        Assert.Equal(content, Filled(path));
    }

    [Fact]
    public void ADryRun_WritesNothing()
    {
        var content = $"{{\"password\": \"{A}\"}}";
        var (path, exit, stderr) = Run("a.json", content, "--dry-run");

        Assert.Equal(0, exit);
        Assert.Equal("  line 1:\n  - {\"password\": \"[REDACTED: pw]\"}\n  + {\"password\": \"# tswap: pw:json\"}\n\n(dry run) 1 line(s) would be modified.\n", stderr);
        Assert.Equal(content, File.ReadAllText(path));
    }

    [Fact]
    public void AByteOrderMark_IsKept()
    {
        var path = _m.PathOf("bom.json");
        File.WriteAllText(path, $"{{\"password\": \"{A}\"}}", new UTF8Encoding(true));

        _m.Ok("", "tocomment", path);

        Assert.Equal([0xEF, 0xBB, 0xBF, .. "{\"password\": \"# tswap: pw:json\"}"u8], File.ReadAllBytes(path));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AValueNeedingEscapes_IsFound_HoweverItIsSpelled(bool everyCharacterEscaped)
    {
        var spelled = everyCharacterEscaped ? string.Concat(Hard.Select(static c => $"\\u{(int)c:x4}")) : JsonSerializer.Serialize(Hard)[1..^1];
        var (path, exit, stderr) = Run("a.json", $"{{\"k\": \"{spelled}\"}}");

        Assert.Equal(0, exit);
        Assert.DoesNotContain(spelled, stderr);
        Assert.Equal("{\"k\": \"# tswap: hard:json\"}", File.ReadAllText(path));
        using var filled = JsonDocument.Parse(Filled(path));
        Assert.Equal(Hard, filled.RootElement.GetProperty("k").GetString());
    }

    [Fact]
    public void EverythingElse_IsLeft_AndReportedOnce()
    {
        var base64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(A));
        var content = $$"""
            {
              "{{A}}": 1,
              "url": "https://u:{{A}}@h/",
              "pin": 4711,
              // {{A}} {{A}}
              "data": "{{base64}}",
              "pinText": "4711",
              "id": "14711"
            }
            """.ReplaceLineEndings("\n");
        var (path, exit, stderr) = Run("a.json", content);

        Assert.Equal(0, exit);
        Assert.Equal(content.Replace("\"4711\"", "\"# tswap: pin:json\""), File.ReadAllText(path));
        Assert.Equal(
            "  line 7:\n  -   \"pinText\": \"[REDACTED: pin]\",\n  +   \"pinText\": \"# tswap: pin:json\",\n" +
            LeftOn(2, "pw") + LeftOn(3, "pw") + LeftOn(4, "pin") + LeftOn(5, "pw") + LeftOn(6, "pw") +
            $"\n✓ 1 line(s) updated in {path}\n", stderr);
        Assert.DoesNotContain(base64, stderr);
    }

    [Fact]
    public void ATrailingLineFeed_MakesItAnotherValue()
    {
        var content = $"{{\"k\": \"{A}\\n\"}}";
        var (path, exit, stderr) = Run("a.json", content);

        Assert.Equal(0, exit);
        Assert.Equal(LeftOn(1, "pw") + "File unchanged.\n", stderr);
        Assert.Equal(content, File.ReadAllText(path));
    }

    [Fact]
    public void APreviousValue_GetsAPreviousMarker()
    {
        _m.Ok("Bbbbbbbbbbbbbbbbbbbb2", "ingest", "pw", "--rotate");
        var content = $"[\"{A}\", \"Bbbbbbbbbbbbbbbbbbbb2\"]";
        var (path, exit, _) = Run("a.json", content);

        Assert.Equal(0, exit);
        Assert.Equal("[\"# tswap: pw:previous:json\", \"# tswap: pw:json\"]", File.ReadAllText(path));
        Assert.Equal(content, Filled(path));
    }

    [Fact]
    public void ASecondRun_FindsNothing()
    {
        var (path, _, _) = Run("a.json", $"{{\"k\": \"{A}\"}}");
        var once = File.ReadAllText(path);

        var (exit, _, stderr) = _m.Run("", "tocomment", path);

        Assert.Equal(0, exit);
        Assert.Equal("No secrets found. File unchanged.\n", stderr.ReplaceLineEndings("\n"));
        Assert.Equal(once, File.ReadAllText(path));
    }

    [Theory]
    [InlineData("a.json", "{'k': 'v'}", "isn't valid JSON, line 1")]
    [InlineData("a.json", "{\n\"k\": \"" + A + "\"\n", "isn't valid JSON")]
    [InlineData("a.ndjson", "{\"k\": \"" + A + "\"}\n{\"k\": \"" + A + "\"}\n", "isn't valid JSON, line 2")]
    [InlineData("a.json", "", "isn't valid JSON")]
    [InlineData("a.json", "{\"k\": \"" + A + "\", \"cmd\": \"use # tswap: pw:json\"}", "refuse to fill a.json as it is")]
    [InlineData("a.json", "{\"k\": \"" + A + "\", \"j\": \"# tswap: pw\"}", "needs the json word")]
    [InlineData("a.json", "{\"k\": \"" + A + "\"} // # tswap: " + A + ".x", "refuse to fill a.json as it is")]
    // Without a stored value in it.
    [InlineData("a.json", "{\"cmd\": \"use # tswap: pw:json\"}", "refuse to fill a.json as it is")]
    [InlineData("a.json", "{\"j\": \"# tswap: pw\"}", "needs the json word")]
    [InlineData("a.json", "{\"# tswap: pw:json\": 1}", "refuse to fill a.json as it is")]
    [InlineData("a.json", "{\"k\": 1} // # tswap: nope", "refuse to fill a.json as it is")]
    public void AFileTheFillWouldRefuse_IsLeftUnchanged(string name, string content, string reason)
    {
        foreach (var options in new string[][] { [], ["--dry-run"] })
        {
            var (path, exit, stderr) = Run(name, content, options);

            Assert.Equal(1, exit);
            Assert.Contains(reason, stderr);
            Assert.Contains("File unchanged.", stderr);
            Assert.Equal(content, File.ReadAllText(path));
        }
        if (!content.Contains("# tswap:"))
            return; // nothing to fill
        // And the fill does refuse it.
        var (applied, stdout, _) = _m.Run("", ["apply", _m.PathOf(name)]);
        Assert.Equal((1, ""), (applied, stdout));
    }

    [Theory]
    [InlineData("Dockerfile", "in a Dockerfile, '#' after a value is not a comment")]
    [InlineData("app.properties", "in a .properties file, '#' after a value is part of the value")]
    [InlineData("app.xml", "it looks like XML (its name has '.xml'), which has no '#' comments")]
    [InlineData("app.py", "tswap doesn't know from its name that it takes '#' comments")]
    [InlineData("noextension", "tswap doesn't know from its name that it takes '#' comments")]
    public void AnUnlistedFormat_IsRefused_BeforeTheUnlock_WithTheList(string name, string why)
    {
        var content = $"PW={A}\n";
        var (path, exit, stderr) = Run(name, content);

        Assert.Equal(1, exit);
        Assert.Contains($"tocomment doesn't support '{path}': {why}", stderr);
        Assert.EndsWith($"Supported, by the file's name: {ToCommentFormats.Supported}.\n", stderr);
        Assert.Contains("pass the value with `tswap run … {{name}}`", stderr);
        Assert.Equal(content, File.ReadAllText(path));
        Assert.Empty(_m.Keys.Challenges);
    }

    [Theory]
    [InlineData("a.ini", true)]
    [InlineData("a.conf", true)]
    [InlineData("a.txt", true)]
    [InlineData("a.env", false)]
    [InlineData("a.toml", false)]
    [InlineData("a.yaml", false)]
    [InlineData("a.sh", false)]
    [InlineData("a.tf", false)]
    public void WhereTheReaderDecidesAboutComments_ANoteSaysSo(string name, bool note)
    {
        // Comments of both kinds: '#' ones are known there.
        var content = $"; one\n# two\npassword = {A}\n";
        foreach (var dryRun in new[] { true, false })
        {
            var (path, exit, stderr) = Run(name, content, dryRun ? ["--dry-run"] : []);

            Assert.Equal(0, exit);
            Assert.Equal(dryRun ? content : "; one\n# two\npassword = \"\"  # tswap: pw\n", File.ReadAllText(path));
            Assert.Equal(note, stderr.Contains("Note: a filled copy keeps the marker as a comment after the value. Not every program that reads " +
                                               "such a file takes a '#' there "));
            if (!dryRun)
                Assert.Equal($"; one\n# two\npassword = \"{A}\"  # tswap: pw\n", Filled(path));
        }
    }

    [Theory]
    [InlineData("a.ini")]
    [InlineData("a.conf")]
    [InlineData("a.txt")]
    public void AFileWithOnlySemicolonComments_IsRefused(string name)
    {
        var content = $"; the database\n[db]\npassword = {A}\n";
        foreach (var options in new string[][] { [], ["--dry-run"] })
        {
            var (path, exit, stderr) = Run(name, content, options);

            Assert.Equal(1, exit);
            Assert.Contains("has ';' comments and no '#' ones", stderr);
            Assert.Equal(content, File.ReadAllText(path));
        }
    }
}
