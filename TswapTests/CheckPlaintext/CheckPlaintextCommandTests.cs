using System.Diagnostics;
using System.Text;
using System.Text.Json;
using TswapCore;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests.CheckPlaintext;

/// <summary>
/// Brief B6, Task 2: <c>check --plaintext</c> through the CLI on a record vault. Output is compared with line endings
/// normalised; JSON is parsed; every row asserts that no output holds the value or its base64, and every successful row
/// that no value was decrypted while metadata was read.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class CheckPlaintextCommandTests : IDisposable
{
    private const string Value = "Kv8-moth-Rain-27";
    private static readonly string Value64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(Value));
    private const string Plaintext = " — PLAINTEXT value of a stored secret";

    private readonly FleetMachine _m = new("check-plaintext", SimulatedYubiKeyService.WithKeys(SerialA));
    private readonly List<(string File, Stamp Version)> _values = [];
    private readonly List<string> _metadataRead = [];
    private readonly List<string> _modeRestore = [];
    private readonly string _repo;

    public CheckPlaintextCommandTests()
    {
        _m.StoreOpened = store =>
        {
            store.ValueDecrypted = (file, version) => _values.Add((file, version));
            store.RecordDecrypted = _metadataRead.Add;
        };
        _repo = _m.PathOf("repo");
        Directory.CreateDirectory(_repo);
    }

    public void Dispose()
    {
        PlaintextScan.OpenReadForTests = null;
        PlaintextScan.MaxScanBytesForTests = null;
        PlaintextScan.MaxParseBytesForTests = null;
        PlaintextScan.ListForTests = null;
        TswapCli.Commands.CheckCommand.FlushFaultForTests = null;
        if (!OperatingSystem.IsWindows())
        {
            foreach (var path in _modeRestore)
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        _m.Dispose();
    }

    private void Init()
    {
        InitRecordVault(_m);
        _m.Ok(Value, "ingest", "db");
    }

    private string Write(string relative, string content)
    {
        var path = Path.Combine(_repo, relative.Replace('/', Path.DirectorySeparatorChar));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, Encoding.UTF8.GetBytes(content));
        return path;
    }

    private (int Exit, string Out, string Err) Run(params string[] args)
    {
        _values.Clear();
        _metadataRead.Clear();
        _m.Keys.Challenges.Clear();
        var (exit, stdout, stderr) = _m.Run("", args);
        return (exit, stdout.ReplaceLineEndings("\n"), stderr.ReplaceLineEndings("\n"));
    }

    /// <summary>No output holds a value (or its base64); never prints the texts.</summary>
    private static void NoValue((int Exit, string Out, string Err) run, string row, params string[] values)
    {
        foreach (var v in values.Append(Value).Append(Value64))
        {
            Assert.True(!run.Out.Contains(v, StringComparison.Ordinal), row + ": stdout holds a value");
            Assert.True(!run.Err.Contains(v, StringComparison.Ordinal), row + ": stderr holds a value");
        }
    }

    private void NothingDecrypted(string row)
    {
        Assert.True(_values.Count == 0, row + ": a value was decrypted");
        Assert.True(_metadataRead.Count > 0, row + ": no metadata was read");
    }

    private static string Summary(int ok, int warnings, int missing, int plaintext, int unreadable, int scanned, int links = 0, int git = 0) =>
        $"\nSummary: {ok} ok, {warnings} warning(s), {missing} missing, {plaintext} plaintext, {unreadable} unreadable\n" +
        $"Scanned {scanned} file(s) for stored values in plain text; {links} link(s) inside the folder not followed; {git} git object or LFS folder(s) not walked.\n";

    [Fact]
    public void APlaintextValue_IsReported_ExitOne()
    {
        Init();
        var file = Write("a.yaml", "password: Kv8-moth-Rain-27\n");

        var run = Run("check", "--plaintext", file);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Out == $"\n{file}:\n  ✗ db (line 1){Plaintext}\n" + Summary(0, 0, 0, 1, 0, 1), "first row stdout");
        NoValue(run, "first row");
        NothingDecrypted("first row");
    }

    [Fact]
    public void PlainCheck_IsUnchanged_AndOpensNoVault()
    {
        Init();
        var file = Write("a.yaml", "password: Kv8-moth-Rain-27\n");

        var run = Run("check", file);

        Assert.Equal(0, run.Exit);
        Assert.Equal("No # tswap: markers found.\n", run.Out);
        Assert.Empty(_m.Keys.Challenges);
    }

    [Theory]
    [InlineData("--plaintext", "{0}")]
    [InlineData("{0}", "--plaintext", "--plaintext")]
    public void TheFlag_MayComeAnywhere_AndRepeat(params string[] pattern)
    {
        Init();
        var file = Write("a.yaml", "password: Kv8-moth-Rain-27\n");

        var run = Run(["check", .. pattern.Select(p => string.Format(System.Globalization.CultureInfo.InvariantCulture, p, file))]);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Out == $"\n{file}:\n  ✗ db (line 1){Plaintext}\n" + Summary(0, 0, 0, 1, 0, 1), "flag order stdout");
    }

    [Fact]
    public void MarkersAndPlaintext_AreReportedTogether()
    {
        Init();
        var file = Write("b.yaml", "x: \"\"  # tswap: db\nold: Kv8-moth-Rain-27\n");

        var run = Run("check", file, "--plaintext");

        Assert.Equal(1, run.Exit);
        Assert.True(run.Out == $"\n{file}:\n  ✓ db (line 1)\n  ✗ db (line 2){Plaintext}\n" + Summary(1, 0, 0, 1, 0, 1), "b.yaml stdout");
        NoValue(run, "b.yaml");
        NothingDecrypted("b.yaml");
    }

    private static List<(string File, int Line, string Name, string Status, string? Problem)> Entries(JsonElement root) =>
        [.. root.GetProperty("results").EnumerateArray().Select(e => (e.GetProperty("file").GetString()!, e.GetProperty("line").GetInt32(),
            e.GetProperty("name").GetString()!, e.GetProperty("status").GetString()!,
            e.TryGetProperty("problem", out var p) ? p.GetString() : null))];

    private static void Counts(JsonElement root, string row, int ok, int warning, int missing, int plaintext, int unreadable, int scanned,
        int links = 0, int git = 0)
    {
        int[] expected = [ok, warning, missing, plaintext, unreadable, scanned, links, git];
        int[] actual = [.. new[] { "ok", "warning", "missing", "plaintext", "unreadable", "scanned", "skippedLinks", "skippedGit" }
            .Select(n => root.GetProperty(n).GetInt32())];
        Assert.True(expected.SequenceEqual(actual), $"{row}: counts {string.Join(",", actual)}");
    }

    [Theory]
    [InlineData("--json", "--plaintext", "{0}")]
    [InlineData("--json", "{0}", "--plaintext")]
    public void TheJsonReport_HasTheFindings_AndTheNewCounts(params string[] pattern)
    {
        Init();
        var file = Write("b.yaml", "x: \"\"  # tswap: db\nold: Kv8-moth-Rain-27\n");

        var run = Run(["check", .. pattern.Select(p => string.Format(System.Globalization.CultureInfo.InvariantCulture, p, file))]);

        Assert.Equal(1, run.Exit);
        using var doc = JsonDocument.Parse(run.Out);
        Assert.True(Entries(doc.RootElement).SequenceEqual([(file, 1, "db", "ok", null), (file, 2, "db", "plaintext", null)]), "json entries");
        Counts(doc.RootElement, "json b.yaml", 1, 0, 0, 1, 0, 1);
        NoValue(run, "json b.yaml");
        NothingDecrypted("json b.yaml");
    }

    [Fact]
    public void TheMarkerResults_EqualPlainChecks()
    {
        Init();
        _m.Ok("burned-value-1", "ingest", "old");
        _m.Ok("", "burn", "old", "test");
        Write("ok.yaml", "a: \"\"  # tswap: db\nb: \"\"  # tswap: nope\n");
        Write("burned.yaml", "c: \"\"  # tswap: old\n");
        Write("secret.yaml", "kind: Secret\ndata:\n  d: \"\"  # tswap: db\n");
        Write("bin/m.yaml", "e: \"\"  # tswap: db\n");
        Write("v.json", "{\"f\": \"# tswap: db:json\"}\n");

        static HashSet<(string, string)> MarkerLines(string output)
        {
            HashSet<(string, string)> lines = [];
            string? file = null;
            foreach (var line in output.Split('\n'))
            {
                if (line.EndsWith(':') && !line.StartsWith(' '))
                    file = line;
                else if (line.StartsWith("  ", StringComparison.Ordinal) && !line.Contains("PLAINTEXT", StringComparison.Ordinal))
                    lines.Add((file!, line));
            }
            return lines;
        }

        var plain = Run("check", _repo);
        var withPlaintext = Run("check", "--plaintext", _repo);

        Assert.Equal(1, plain.Exit);
        Assert.Equal(1, withPlaintext.Exit);
        var expected = MarkerLines(plain.Out);
        // ok, nope, old (burned), the Secret's data: marker and the JSON one; bin/ is skipped by both.
        Assert.True(expected.Count == 5, "plain check's marker lines: " + expected.Count);
        Assert.True(expected.SetEquals(MarkerLines(withPlaintext.Out)), "marker parity");
        var plainSummary = plain.Out.Split('\n').Single(l => l.StartsWith("Summary: ", StringComparison.Ordinal));
        Assert.True(withPlaintext.Out.Split('\n').Single(l => l.StartsWith("Summary: ", StringComparison.Ordinal))
            .StartsWith(plainSummary + ", ", StringComparison.Ordinal), "the same marker counts");
    }

    /// <summary>PR #525 r1 (MiMo M2): .git's files are scanned for plaintext, but its markers aren't reported (D8).</summary>
    [Fact]
    public void MarkersUnderDotGit_AreNotReported_ButItsPlaintextIs()
    {
        Init();
        var file = Write(".git/m.yaml", "x: \"\"  # tswap: db\nold: Kv8-moth-Rain-27\n");

        var run = Run("check", "--plaintext", _repo);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Out == $"\n{file}:\n  ✗ db (line 2){Plaintext}\n" + Summary(0, 0, 0, 1, 0, 1), ".git stdout");
        NoValue(run, ".git markers");
    }

    /// <summary>PR #525 r1 (GLM 6): a worded marker's JSON entry keeps plain check's shape: name, then words apart.</summary>
    [Fact]
    public void AWordedMarker_InJson_HasItsNameAndItsWords()
    {
        Init();
        var file = Write("w.yaml", "x: \"\"  # tswap: db:plain\n");

        var run = Run("check", "--plaintext", "--json", file);

        Assert.Equal(0, run.Exit);
        using var doc = JsonDocument.Parse(run.Out);
        var entry = Assert.Single(doc.RootElement.GetProperty("results").EnumerateArray());
        Assert.Equal("db", entry.GetProperty("name").GetString());
        Assert.Equal("plain", entry.GetProperty("words").GetString());
        Assert.Equal("ok", entry.GetProperty("status").GetString());
    }

    [Fact]
    public void ThePreviousValue_IsReportedAsPrevious()
    {
        Init();
        _m.Ok("", "burn", "db", "test");
        _m.Ok("Zr4-lamp-Fog-81", "ingest", "--rotate", "db");
        var file = Write("c.yaml", "old: Kv8-moth-Rain-27\n");

        var run = Run("check", "--plaintext", file);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Out.Contains($"  ✗ db:previous (line 1){Plaintext}\n", StringComparison.Ordinal), "expected text");
        NoValue(run, "previous", "Zr4-lamp-Fog-81");
        NothingDecrypted("previous");
    }

    [Fact]
    public void ABurnedValue_IsStillPlaintext()
    {
        Init();
        _m.Ok("", "burn", "db", "test");
        var file = Write("c.yaml", "old: Kv8-moth-Rain-27\n");

        var run = Run("check", "--plaintext", file);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Out.Contains($"  ✗ db (line 1){Plaintext}\n", StringComparison.Ordinal), "expected text");
        NoValue(run, "burned value");
    }

    [Fact]
    public void ABurnedMarker_WithoutPlaintext_ExitsTwo()
    {
        Init();
        _m.Ok("", "burn", "db", "test");
        var file = Write("d.yaml", "x: \"\"  # tswap: db\n");

        var run = Run("check", "--plaintext", file);

        Assert.Equal(2, run.Exit);
        Assert.True(run.Out == $"\n{file}:\n  ⚠ db (line 1) — BURNED, needs rotation\n" + Summary(0, 1, 0, 0, 0, 1), "burned marker stdout");
    }

    [Fact]
    public void ABadMarkerHoldingTheValue_PrintsNoTail()
    {
        Init();
        var file = Write("e.yaml", "x: \"\"  # tswap: db.Kv8-moth-Rain-27\n");

        var run = Run("check", "--plaintext", file);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Out == $"\n{file}:\n  ✗ (line 1) — BAD MARKER: Fields aren't substituted.\n  ✗ db (line 1){Plaintext}\n" +
            Summary(0, 0, 1, 1, 0, 1), "dotted marker stdout");
        NoValue(run, "dotted marker");
    }

    [Fact]
    public void TheValueAsAMarkerName_IsRedacted_InTextAndJson()
    {
        Init();
        var file = Write("f.yaml", "x: \"\"  # tswap: Kv8-moth-Rain-27\n");

        var text = Run("check", "--plaintext", file);
        var json = Run("check", "--plaintext", "--json", file);

        Assert.Equal(1, text.Exit);
        Assert.True(text.Out == $"\n{file}:\n  ✗ [REDACTED: db] (line 1) — NOT FOUND\n  ✗ db (line 1){Plaintext}\n" +
            Summary(0, 0, 1, 1, 0, 1), "value-as-name stdout");
        Assert.Equal(1, json.Exit);
        using var doc = JsonDocument.Parse(json.Out);
        Assert.True(Entries(doc.RootElement).SequenceEqual([(file, 1, "[REDACTED: db]", "missing", null), (file, 1, "db", "plaintext", null)]), "json entries");
        NoValue(text, "value-as-name text");
        NoValue(json, "value-as-name json");
    }

    [Fact]
    public void ANonAsciiValueInABadMarker_PrintsNoTail_NorItsPrintableForm()
    {
        Init();
        _m.Ok("Kv8-möth-Rain-27", "ingest", "uni");
        var file = Write("g.yaml", "x: \"\"  # tswap: db.Kv8-möth-Rain-27\n");

        var run = Run("check", "--plaintext", file);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Out.Contains("  ✗ (line 1) — BAD MARKER: Fields aren't substituted.\n", StringComparison.Ordinal), "expected text");
        NoValue(run, "non-ASCII", "Kv8-möth-Rain-27", "Kv8-m?th-Rain-27", "m?th");
    }

    [Fact]
    public void BadMarkersHoldingAShortValue_PrintNoTail()
    {
        Init();
        _m.Ok("7139", "ingest", "pin");
        var file = Write("h.yaml", "x: \"\"  # tswap: pin.7139abc\ny: \"\"  # tswap: correct.horse battery\n");

        var run = Run("check", "--plaintext", file);

        Assert.Equal(1, run.Exit);
        Assert.Equal(2, run.Out.Split("  ✗ (line ").Length - 1);
        Assert.True(run.Out.Contains("  ✗ (line 1) — BAD MARKER: ", StringComparison.Ordinal), "expected text");
        Assert.True(run.Out.Contains("  ✗ (line 2) — BAD MARKER: ", StringComparison.Ordinal), "expected text");
        NoValue(run, "short value in a bad marker", "7139", "horse");
    }

    [Fact]
    public void AShortValueInsideAMarkerName_IsRedacted()
    {
        Init();
        _m.Ok("7139", "ingest", "pin");
        var file = Write("h2.yaml", "x: \"\"  # tswap: pin7139\n");

        var text = Run("check", "--plaintext", file);
        var json = Run("check", "--plaintext", "--json", file);

        Assert.Equal(1, text.Exit);
        Assert.True(text.Out == $"\n{file}:\n  ✗ pin[REDACTED: pin] (line 1) — NOT FOUND\n" + Summary(0, 0, 1, 0, 0, 1), "pin7139 stdout");
        using var doc = JsonDocument.Parse(json.Out);
        Assert.True(Entries(doc.RootElement).SequenceEqual([(file, 1, "pin[REDACTED: pin]", "missing", null)]), "json entries");
        NoValue(text, "pin7139 text", "7139");
        NoValue(json, "pin7139 json", "7139");
    }

    [Fact]
    public void TheExceptionNet_RedactsATswapExceptionsMessage()
    {
        Init();
        var file = Write("a.txt", "nothing\n");
        PlaintextScan.OpenReadForTests = _ => throw new TswapException("x " + Value + " y");

        var run = Run("check", "--plaintext", file);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Err.Contains("x [REDACTED: db] y", StringComparison.Ordinal), "expected text");
        NoValue(run, "exception net");
    }

    [Fact]
    public void TheExceptionNet_RedactsAnyOtherExceptionsMessage()
    {
        Init();
        var file = Write("a.txt", "nothing\n");
        PlaintextScan.OpenReadForTests = _ => throw new InvalidOperationException("x " + Value + " y");

        var run = Run("check", "--plaintext", file);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Err.Contains("x [REDACTED: db] y", StringComparison.Ordinal), "expected text");
        NoValue(run, "exception net, other");
    }

    [Fact]
    public void TheExceptionNet_CoversTheFlush()
    {
        Init();
        var file = Write("a.txt", "nothing\n");
        TswapCli.Commands.CheckCommand.FlushFaultForTests = () => throw new InvalidOperationException("x " + Value + " y");

        var run = Run("check", "--plaintext", file);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Err.Contains("x [REDACTED: db] y", StringComparison.Ordinal), "the flush's error, redacted");
        NoValue(run, "flush net");
    }

    [Fact]
    public void AFlushError_AfterABodyError_KeepsTheBodysError_Redacted()
    {
        Init();
        var file = Write("a.txt", "nothing\n");
        PlaintextScan.OpenReadForTests = _ => throw new TswapException("a " + Value + " b", 3);
        TswapCli.Commands.CheckCommand.FlushFaultForTests = () => throw new InvalidOperationException("c " + Value + " d");

        var run = Run("check", "--plaintext", file);

        Assert.Equal(3, run.Exit);
        Assert.True(run.Err.Contains("a [REDACTED: db] b", StringComparison.Ordinal), "the body's error, redacted");
        Assert.True(!run.Err.Contains("c [REDACTED: db] d", StringComparison.Ordinal), "the flush's error doesn't replace it");
        NoValue(run, "body and flush errors");
    }

    [Fact]
    public void AnExceptionBeforeTheMatcher_PrintsNoMessage()
    {
        Init();
        var file = Write("a.txt", "nothing\n");
        _m.StoreOpened = store => store.RecordDecrypted = _ => throw new InvalidOperationException("x " + Value + " y");

        var run = Run("check", "--plaintext", file);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Err.Contains("'check --plaintext' couldn't load the vault (InvalidOperationException); nothing was read.",
            StringComparison.Ordinal), "the fixed text");
        NoValue(run, "pre-matcher exception");
    }

    [Fact]
    public void AVaultLineWrittenAfterTheMatcher_IsStillHeld_AndRedacted()
    {
        Init();
        var file = Write("a.txt", "nothing\n");
        RecordVaultStore? store = null;
        var seams = _m.StoreOpened;
        _m.StoreOpened = s =>
        {
            seams?.Invoke(s);
            store = s;
        };
        // The walk runs after the matcher exists; a vault line written then still goes through the hold.
        PlaintextScan.OpenReadForTests = p =>
        {
            store!.Seen!.Warnings!.WriteLine("x " + Value + " y");
            return File.OpenRead(p);
        };

        var run = Run("check", "--plaintext", file);

        Assert.Equal(0, run.Exit);
        Assert.True(run.Err.Contains("x [REDACTED: db] y", StringComparison.Ordinal), "held and redacted");
        NoValue(run, "line after the matcher");
    }

    /// <summary>
    /// Makes the file named like <paramref name="path"/> fail to open, and returns the opens that failed. The seam is
    /// called with the path the walk opens, under the root's real path (on macOS /private/var, while a test spells
    /// /var), so it matches by file name; each caller asserts the seam fired, so a seam that never matches fails the row.
    /// </summary>
    private List<string> Unreadable(string path)
    {
        var name = Path.GetFileName(path);
        List<string> failed = [];
        PlaintextScan.OpenReadForTests = p =>
        {
            if (Path.GetFileName(p) != name)
                return File.OpenRead(p);
            failed.Add(p);
            throw new IOException("x");
        };
        return failed;
    }

    /// <summary>
    /// PR #525 r1 (macOS CI): a root given through a link, as macOS's temporary folder (/var is a link to /private/var).
    /// The walk opens files under the root's real path; the file is still reported under the path as given.
    /// </summary>
    [Fact]
    public void AnUnreadableFile_UnderARootGivenThroughALink_ExitsTwo()
    {
        Init();
        Write("a.txt", "x\n");
        var link = _m.PathOf("repo-link");
        try
        {
            Directory.CreateSymbolicLink(link, _repo);
        }
        catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows())
        {
            return;
        }
        catch (IOException e) when (OperatingSystem.IsWindows() && e.HResult == unchecked((int)0x80070522))
        {
            return;
        }
        // The file named as the user names it, through the link (on macOS every test path is spelled that way).
        var failed = Unreadable(Path.Combine(link, "a.txt"));

        var run = Run("check", "--plaintext", link);
        Assert.True(failed.Count > 0, "the seam made the file unreadable");

        Assert.Equal(2, run.Exit);
        Assert.True(run.Out == $"\n{Path.Combine(link, "a.txt")}:\n  ⚠ UNREADABLE: couldn't be read; not scanned\n" + Summary(0, 0, 0, 0, 1, 0),
            "linked root stdout");
    }

    [Fact]
    public void AnUnreadableFile_ExitsTwo_InTextAndJson()
    {
        Init();
        var ok = Write("ok.yaml", "a: \"\"  # tswap: db\n");
        var a = Write("a.txt", "x\n");
        var failed = Unreadable(a);

        var text = Run("check", "--plaintext", _repo);
        Assert.True(failed.Count > 0, "the seam made the file unreadable");
        var json = Run("check", "--plaintext", "--json", _repo);

        Assert.Equal(2, text.Exit);
        Assert.True(text.Out == $"\n{a}:\n  ⚠ UNREADABLE: couldn't be read; not scanned\n\n{ok}:\n  ✓ db (line 1)\n" + Summary(1, 0, 0, 0, 1, 1),
            "unreadable stdout");
        Assert.Equal(2, json.Exit);
        using var doc = JsonDocument.Parse(json.Out);
        Assert.True(Entries(doc.RootElement).SequenceEqual([(a, 0, "", "unreadable", "couldn't be read; not scanned"), (ok, 1, "db", "ok", null)]), "json entries");
        Counts(doc.RootElement, "unreadable json", 1, 0, 0, 0, 1, 1);
    }

    [Fact]
    public void PlaintextBeatsUnreadable()
    {
        Init();
        Write("ok.yaml", "a: \"\"  # tswap: db\n");
        var a = Write("a.txt", "x\n");
        var b = Write("b.txt", Value + "\n");
        var failed = Unreadable(a);

        var run = Run("check", "--plaintext", _repo);
        Assert.True(failed.Count > 0, "the seam made the file unreadable");

        Assert.Equal(1, run.Exit);
        Assert.True(run.Out.Contains($"\n{a}:\n  ⚠ UNREADABLE: couldn't be read; not scanned\n\n{b}:\n  ✗ db (line 1){Plaintext}\n",
            StringComparison.Ordinal), "both lines");
        NoValue(run, "plaintext beats unreadable");
    }

    [Fact]
    public void AMissingMarkerBeatsUnreadable()
    {
        Init();
        var m = Write("ok.yaml", "a: \"\"  # tswap: nope\n");
        var a = Write("a.txt", "x\n");
        var failed = Unreadable(a);

        var run = Run("check", "--plaintext", _repo);
        Assert.True(failed.Count > 0, "the seam made the file unreadable");

        Assert.Equal(1, run.Exit);
        Assert.True(run.Out.Contains($"\n{a}:\n  ⚠ UNREADABLE: couldn't be read; not scanned\n\n{m}:\n  ✗ nope (line 1) — NOT FOUND\n",
            StringComparison.Ordinal), "both lines");
    }

    [Fact]
    public void AnUnlistableFolder_IsUnreadable_NotAnError_OnUnix()
    {
        if (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess)
            return;
        Init();
        Write("sub/a.yaml", "a: \"\"  # tswap: db\n");
        var sub = Path.Combine(_repo, "sub");
        File.SetUnixFileMode(sub, UnixFileMode.None);
        _modeRestore.Add(sub);

        var run = Run("check", "--plaintext", _repo);

        Assert.Equal(2, run.Exit);
        Assert.True(run.Out == $"\n{sub}:\n  ⚠ UNREADABLE: a folder that couldn't be listed; not scanned\n" + Summary(0, 0, 0, 0, 1, 0),
            "unlistable stdout");
    }

    [Fact(Timeout = 30_000)]
    public async Task AFifo_IsNotRegular_AndNeverOpened_OnUnix()
    {
        if (OperatingSystem.IsWindows())
            return;
        var mkfifo = Environment.GetEnvironmentVariable("PATH")!.Split(':')
            .Select(d => Path.Combine(d, "mkfifo")).FirstOrDefault(File.Exists);
        if (mkfifo is null)
            return;
        Init();
        var fifo = Path.Combine(_repo, "pipe");
        var start = new ProcessStartInfo(mkfifo);
        start.ArgumentList.Add(fifo);
        using (var p = Process.Start(start)!)
        {
            await p.WaitForExitAsync();
            Assert.Equal(0, p.ExitCode);
        }

        var run = await Task.Run(() => Run("check", "--plaintext", _repo));

        Assert.Equal(2, run.Exit);
        Assert.True(run.Out == $"\n{fifo}:\n  ⚠ UNREADABLE: not a regular file; not read\n" + Summary(0, 0, 0, 0, 1, 0), "fifo stdout");
    }

    [Fact]
    public void AVaultWithoutFingerprints_Refuses_BeforeAnyFileIsOpened()
    {
        InitFormatTwoVault(_m);
        _m.Ok("legacy-value-1", "ingest", "legacy");
        var file = Write("a.txt", "legacy-value-1\n");
        List<string> opened = [];
        PlaintextScan.OpenReadForTests = p =>
        {
            opened.Add(p);
            return File.OpenRead(p);
        };

        var run = Run("check", "--plaintext", file);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Err.Contains("'check --plaintext' recognises secrets by their fingerprints, and 1 record(s)", StringComparison.Ordinal), "expected text");
        Assert.True(run.Err.Contains("The file was not read.", StringComparison.Ordinal), "expected text");
        Assert.True(run.Out == "", "stdout empty");
        Assert.Empty(opened);
        NoValue(run, "format 2", "legacy-value-1");
    }

    [Fact]
    public void AMissingPath_IsRefused_BeforeTheVaultIsOpened()
    {
        Init();
        var missing = Path.Combine(_repo, "no", "such");

        var run = Run("check", "--plaintext", missing);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Err.Contains($"Path not found: {missing}", StringComparison.Ordinal), "expected text");
        Assert.Empty(_m.Keys.Challenges);
    }

    [Fact]
    public void AFileNameWithALineFeed_PrintsOnOneLine_OnUnix()
    {
        if (OperatingSystem.IsWindows())
            return;
        Init();
        var file = Write("a\nb.txt", Value + "\n");

        var run = Run("check", "--plaintext", _repo);

        Assert.Equal(1, run.Exit);
        Assert.True(run.Out.Contains($"\n{Path.Combine(_repo, "a?b.txt")}:\n", StringComparison.Ordinal), "expected text");
        Assert.True(!run.Out.Split('\n').Contains("b.txt:"), "a line of its own");
        Assert.True(File.Exists(file));
        NoValue(run, "LF name");
    }

    [Fact]
    public void ALinkInside_IsCounted_InTheJsonReport()
    {
        Init();
        var real = Write("real.txt", "x: 1\n");
        try
        {
            File.CreateSymbolicLink(Path.Combine(_repo, "l.txt"), real);
        }
        catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows())
        {
            return;
        }
        catch (IOException e) when (OperatingSystem.IsWindows() && e.HResult == unchecked((int)0x80070522))
        {
            return;
        }

        var run = Run("check", "--plaintext", "--json", _repo);

        Assert.Equal(0, run.Exit);
        using var doc = JsonDocument.Parse(run.Out);
        Assert.Empty(Entries(doc.RootElement));
        Counts(doc.RootElement, "link json", 0, 0, 0, 0, 0, 1, links: 1);
        NothingDecrypted("link json");
    }

    [Fact]
    public void PlainChecksJson_HasNoNewMembers()
    {
        Init();
        var file = Write("ok.yaml", "a: \"\"  # tswap: db\n");

        var run = Run("check", "--json", file);

        Assert.Equal(0, run.Exit);
        using var doc = JsonDocument.Parse(run.Out);
        Assert.Equal(["results", "ok", "warning", "missing"], doc.RootElement.EnumerateObject().Select(p => p.Name));
    }
}
