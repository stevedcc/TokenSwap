using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using TswapCore;
using Xunit;
using static TswapTests.CheckPlaintext.PlaintextTestMatcher;

namespace TswapTests.CheckPlaintext;

/// <summary>
/// Brief B6, Task 1: <see cref="PlaintextScan"/>'s walk (D4, D4a), read (D5), decode (D2, D3, D6) and root checks, row by
/// row. Every folder a row calls a git directory holds a regular file <c>HEAD</c> and a folder <c>refs</c>; those HEAD
/// files are read like any other file, so each row's expected <c>FilesScanned</c> adds them to the files the row names.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class PlaintextScanTests : IDisposable
{
    private readonly PlaintextTestMatcher _m = new();
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "b6-walk-" + Guid.NewGuid().ToString("N"));
    private readonly List<string> _modeRestore = [];
    private readonly List<string> _shortFolders = [];
    private static readonly byte[] Value = Encoding.UTF8.GetBytes(Db);

    public PlaintextScanTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        PlaintextScan.OpenReadForTests = null;
        PlaintextScan.MaxScanBytesForTests = null;
        PlaintextScan.MaxParseBytesForTests = null;
        PlaintextScan.ListForTests = null;
        if (!OperatingSystem.IsWindows())
        {
            foreach (var path in _modeRestore)
                File.SetUnixFileMode(path, Directory.Exists(path)
                    ? UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                    : UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        _m.Dispose();
        Directory.Delete(_dir, recursive: true);
        foreach (var folder in _shortFolders)
            Directory.Delete(folder, recursive: true);
    }

    private string NewRoot(string name = "root")
    {
        var root = Path.Combine(_dir, Guid.NewGuid().ToString("N"), name);
        Directory.CreateDirectory(root);
        return root;
    }

    private static string Native(string relative) => relative.Replace('/', Path.DirectorySeparatorChar);

    private static string Put(string root, string relative, byte[] bytes)
    {
        var path = Path.Combine(root, Native(relative));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static string Put(string root, string relative, string text) => Put(root, relative, Encoding.UTF8.GetBytes(text));

    /// <summary>Makes <paramref name="relative"/> a git directory (a regular file HEAD and a folder refs); returns 1, its HEAD.</summary>
    private static int GitDir(string root, string relative)
    {
        var folder = Path.Combine(root, Native(relative));
        Directory.CreateDirectory(Path.Combine(folder, "refs"));
        File.WriteAllBytes(Path.Combine(folder, "HEAD"), "ref: refs/heads/main\n"u8.ToArray());
        return 1;
    }

    /// <summary>
    /// Runs <paramref name="make"/>; false only where the brief allows skipping: on Windows, no privilege to make links.
    /// </summary>
    private static bool Link(Action make)
    {
        try
        {
            make();
            return true;
        }
        catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows())
        {
            return false;
        }
        catch (IOException e) when (OperatingSystem.IsWindows() && e.HResult == unchecked((int)0x80070522))
        {
            return false;
        }
    }

    private PlaintextScan.Result Scan(string root) => PlaintextScan.Scan(root, PlaintextScan.ResolveRoot(root), _m.Matcher);

    private static (string, int, string?, string?) Hit(string root, string relative, int line, string token = "db") =>
        (Path.Combine(root, Native(relative)), line, token, null);

    private static (string, int, string?, string?) Problem(string root, string relative, string problem) =>
        (Path.Combine(root, Native(relative)), 0, null, problem);

    /// <summary>The findings in the order D3 states (path ordinal, line, problems before tokens, then token ordinal).</summary>
    private static List<(string Path, int Line, string? Token, string? Problem)> Ordered(IEnumerable<(string, int, string?, string?)> findings) =>
        [.. findings.OrderBy(f => f.Item1, StringComparer.Ordinal).ThenBy(f => f.Item2).ThenBy(f => f.Item4 is null ? 1 : 0)
            .ThenBy(f => f.Item3 ?? f.Item4, StringComparer.Ordinal)];

    private static void Expect(PlaintextScan.Result result, string row, int scanned, int links, int git,
        params (string, int, string?, string?)[] findings)
    {
        var actual = result.Findings.Select(f => (f.FilePath, f.Line, f.Token, f.Problem)).ToList();
        Assert.True(Ordered(findings).SequenceEqual(actual), $"{row}: findings {Describe(actual)}");
        Assert.True(result.FilesScanned == scanned, $"{row}: scanned {result.FilesScanned}");
        Assert.True(result.SkippedLinks == links, $"{row}: skipped links {result.SkippedLinks}");
        Assert.True(result.SkippedGit == git, $"{row}: skipped git {result.SkippedGit}");
    }

    /// <summary>Findings carry paths, lines, tokens and fixed problem texts only, never a value: safe to print.</summary>
    private static string Describe(IEnumerable<(string Path, int Line, string? Token, string? Problem)> findings) =>
        string.Join("; ", findings.Select(f => $"{Path.GetFileName(f.Path)}:{f.Line}:{f.Token ?? f.Problem}"));

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private void SetMode(string path, UnixFileMode mode)
    {
        File.SetUnixFileMode(path, mode);
        _modeRestore.Add(path);
    }

    private string ShortFolder()
    {
        var folder = Path.Combine("/tmp", "b6-" + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(4)));
        Directory.CreateDirectory(folder);
        _shortFolders.Add(folder);
        return folder;
    }

    [Fact]
    public void TheLimits_AreSixteenAndFourMiB()
    {
        Assert.Equal(16 * 1024 * 1024, PlaintextScan.MaxScanBytes);
        Assert.Equal(4 * 1024 * 1024, PlaintextScan.MaxParseBytes);
    }

    [Fact]
    public void BuildFolders_HiddenEntries_AndGitsPlainFiles_AreScanned_ButNotItsObjectsOrLfs()
    {
        var root = NewRoot();
        string[] found = ["bin/a.txt", "obj/a.txt", "node_modules/m/a.txt", ".hidden/a.txt", ".env", ".git/config", ".git/COMMIT_EDITMSG", ".git/logs/HEAD"];
        foreach (var f in found)
            Put(root, f, Value);
        var heads = GitDir(root, ".git");
        Put(root, ".git/objects/ab/cdef", Value);
        Put(root, ".git/lfs/objects/x", Value);

        Expect(Scan(root), "first row", 8 + heads, 0, 2, [.. found.Select(f => Hit(root, f, 1))]);
    }

    [Fact]
    public void ObjectsAndLfs_OutsideAGitDirectory_AreWalked()
    {
        var root = NewRoot();
        Put(root, "sub/objects/a.txt", Value);
        Put(root, "sub/lfs/a.txt", Value);

        Expect(Scan(root), "sub objects", 2, 0, 0, Hit(root, "sub/objects/a.txt", 1), Hit(root, "sub/lfs/a.txt", 1));
    }

    [Fact]
    public void ASubmodulesObjects_AreNotWalked()
    {
        var root = NewRoot();
        var heads = GitDir(root, ".git") + GitDir(root, ".git/modules/m");
        Put(root, ".git/modules/m/objects/x", Value);

        Expect(Scan(root), "submodule", heads, 0, 1);
    }

    [Fact]
    public void ARootNamedDotGit_IsWalked()
    {
        var root = NewRoot(".git");
        var heads = GitDir(root, ".");
        Put(root, "config", Value);
        Put(root, "objects/x", Value);

        Expect(Scan(root), "root .git", 1 + heads, 0, 1, Hit(root, "config", 1));
    }

    [Fact]
    public void ObjectsWrittenInAnotherCase_IsWalked()
    {
        var root = NewRoot();
        var heads = GitDir(root, ".git");
        Put(root, ".git/Objects/x", Value);

        Expect(Scan(root), ".git/Objects", 1 + heads, 0, 0, Hit(root, ".git/Objects/x", 1));
    }

    [Fact]
    public void JsonLines_AreDecodedLineByLine()
    {
        var root = NewRoot();
        var line = $"{{\"k\":\"Kv8-moth-R{Bs}u0061in-27\"}}";
        Put(root, "a.jsonl", line + "\n" + line + "\n");

        Expect(Scan(root), "a.jsonl", 1, 0, 0, Hit(root, "a.jsonl", 1), Hit(root, "a.jsonl", 2));
    }

    /// <summary>#690: what <c>redact</c> finds encoded, <c>check</c> reports.</summary>
    [Fact]
    public void AUrlEncodedValue_IsReported()
    {
        var root = NewRoot();
        Put(root, "a.txt", "x\nGET /?k=Kv8%2Dmoth%2dRain-27&b=1\n");
        Put(root, "b.json", "{\"u\": \"https:\\/\\/x\\/?k=Kv8%2Dmoth%2dRain-27\\u0026b=1\"}\n");

        Expect(Scan(root), "url-encoded", 2, 0, 0, Hit(root, "a.txt", 2), Hit(root, "b.json", 1));
    }

    [Fact]
    public void Json5_Templates_AndXml()
    {
        var root = NewRoot();
        Put(root, "b.json5", "{k: 'Kv8-moth-Rain-27'}");
        Put(root, "c.json.tmpl", "{\"k\": {{ .Values.k }}}");
        Put(root, "d.xml", "<k>Kv8-moth-R&#97;in-27</k>");

        Expect(Scan(root), "json5, template, xml", 3, 0, 0,
            Problem(root, "b.json5", PlaintextScan.NotJson), Hit(root, "b.json5", 1), Problem(root, "c.json.tmpl", PlaintextScan.NotJson),
            Hit(root, "d.xml", 1)); // #690
    }

    [Fact]
    public void AYamlSurrogateEscape_IsReportedOrDecoded_NeverNeither()
    {
        var root = NewRoot();
        Put(root, "y.yaml", $"k: \"{Bs}uD800x\"\nv: \"{Bs}uD800Kv8-moth-R{Bs}u0061in-27\"\n");

        var result = Scan(root);

        var actual = result.Findings.Select(f => (f.FilePath, f.Line, f.Token, f.Problem)).ToList();
        var notYaml = Problem(root, "y.yaml", PlaintextScan.NotYaml);
        var decoded = Hit(root, "y.yaml", 2);
        Assert.True(actual.SequenceEqual([notYaml, decoded]) || actual.SequenceEqual([decoded]), "y.yaml: " + Describe(actual));
        Assert.Equal(1, result.FilesScanned);
    }

    [Fact]
    public void AHiddenSystemFile_IsScanned_OnWindows()
    {
        if (!OperatingSystem.IsWindows())
            return;
        var root = NewRoot();
        var path = Put(root, "h.txt", Value);
        File.SetAttributes(path, FileAttributes.Hidden | FileAttributes.System);

        Expect(Scan(root), "hidden system", 1, 0, 0, Hit(root, "h.txt", 1));
    }

    [Fact]
    public void YamlAndJson_ThatDontParse_AreUnreadable_AndTheirRawHitsReported()
    {
        var root = NewRoot();
        Put(root, "a.yaml", "x: [\npassword: Kv8-moth-Rain-27\n");
        Put(root, "a.json", "{ \"a\": \n\"Kv8-moth-Rain-27\"\n");
        Put(root, "t.yaml", "x: [\nnothing: here\n");

        Expect(Scan(root), "parse failures", 3, 0, 0,
            Problem(root, "a.yaml", PlaintextScan.NotYaml), Hit(root, "a.yaml", 2),
            Problem(root, "a.json", PlaintextScan.NotJson), Hit(root, "a.json", 2),
            Problem(root, "t.yaml", PlaintextScan.NotYaml));
    }

    /// <summary>A file of exactly <paramref name="size"/> bytes: one comment line of filler, then <paramref name="last"/> on line 2.</summary>
    private static (byte[] Bytes, int Line) Sized(int size, string last)
    {
        var tail = Encoding.UTF8.GetBytes(last + "\n");
        byte[] bytes = [.. Encoding.UTF8.GetBytes("#" + new string('x', size - tail.Length - 2) + "\n"), .. tail];
        Assert.Equal(size, bytes.Length);
        return (bytes, 2);
    }

    [Fact]
    public void TheParseLimit_CountsTheFilesBytes()
    {
        PlaintextScan.MaxScanBytesForTests = 1024;
        PlaintextScan.MaxParseBytesForTests = 256;
        var root = NewRoot();
        var (big, bigLine) = Sized(257, "k: Kv8-moth-Rain-27");
        var (big2, big2Line) = Sized(257, $"k: \"Kv8-moth-R{Bs}x61in-27\"");
        var (ok, okLine) = Sized(256, $"k: \"Kv8-moth-R{Bs}x61in-27\"");
        Put(root, "big.yaml", big);
        Put(root, "big2.yaml", big2);
        Put(root, "ok.yaml", ok);

        Expect(Scan(root), "parse limit", 3, 0, 0,
            Problem(root, "big.yaml", PlaintextScan.TooLargeToParse), Hit(root, "big.yaml", bigLine),
            Problem(root, "big2.yaml", PlaintextScan.TooLargeToParse), Hit(root, "big2.yaml", big2Line),
            Hit(root, "ok.yaml", okLine));
    }

    [Fact]
    public void TheScanLimit_IsABoundedRead()
    {
        PlaintextScan.MaxScanBytesForTests = 1024;
        PlaintextScan.MaxParseBytesForTests = 256;
        var root = NewRoot();
        var (huge, _) = Sized(1025, "k: Kv8-moth-Rain-27");
        var (edge, edgeLine) = Sized(1024, "k: Kv8-moth-Rain-27");
        Put(root, "huge.txt", huge);
        Put(root, "edge.txt", edge);

        Expect(Scan(root), "scan limit", 1, 0, 0,
            Hit(root, "edge.txt", edgeLine), Problem(root, "huge.txt", PlaintextScan.TooLargeToScan));
    }

    [Fact]
    public void AReadFailure_IsCouldNotRead()
    {
        var root = NewRoot();
        var path = Put(root, "a.txt", Value);
        PlaintextScan.OpenReadForTests = p => p.EndsWith("a.txt", StringComparison.Ordinal) ? throw new IOException("x") : File.OpenRead(p);

        Expect(Scan(root), "read failure", 0, 0, 0, Problem(root, "a.txt", PlaintextScan.CouldNotRead));
        Assert.True(File.Exists(path));
    }

    /// <summary>A stream that never ends: every read fills the buffer with 'x'; <see cref="Requested"/> counts the bytes asked for.</summary>
    private sealed class EndlessStream : Stream
    {
        public long Requested { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            Requested += count;
            Array.Fill(buffer, (byte)'x', offset, count);
            return count;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public void AStreamThatGrowsPastTheLimit_IsTooLarge()
    {
        PlaintextScan.MaxScanBytesForTests = 1024;
        var root = NewRoot();
        Put(root, "a.txt", Value);
        var stream = new EndlessStream();
        PlaintextScan.OpenReadForTests = _ => stream;

        Expect(Scan(root), "growing stream", 0, 0, 0, Problem(root, "a.txt", PlaintextScan.TooLargeToScan));
        // The bound itself: never more than the limit plus one byte asked for.
        Assert.True(stream.Requested <= 1025, "bytes requested: " + stream.Requested);
    }

    [UnixNonRootFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void AnUnreadableFile_IsCouldNotRead_OnUnix()
    {
        var root = NewRoot();
        SetMode(Put(root, "a.txt", Value), UnixFileMode.None);

        Expect(Scan(root), "mode 000 file", 0, 0, 0, Problem(root, "a.txt", PlaintextScan.CouldNotRead));
    }

    [UnixNonRootFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void AnUnlistableFolder_IsCouldNotList_OnUnix()
    {
        var root = NewRoot();
        Put(root, "sub/a.txt", Value);
        SetMode(Path.Combine(root, "sub"), UnixFileMode.None);

        Expect(Scan(root), "mode 000 folder", 0, 0, 0, Problem(root, "sub", PlaintextScan.CouldNotList));
    }

    [UnixNonRootFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void AFolderWithoutSearch_IsCouldNotExamineOrCouldNotList_OnUnix()
    {
        var root = NewRoot();
        Put(root, "sub/a.txt", Value);
        SetMode(Path.Combine(root, "sub"), UnixFileMode.UserRead | UnixFileMode.UserWrite);

        var result = Scan(root);

        var actual = result.Findings.Select(f => (f.FilePath, f.Line, f.Token, f.Problem)).ToList();
        Assert.True(actual.SequenceEqual([Problem(root, "sub/a.txt", PlaintextScan.CouldNotExamine)])
            || actual.SequenceEqual([Problem(root, "sub", PlaintextScan.CouldNotList)]), "0600 folder: " + Describe(actual));
        Assert.Equal(0, result.FilesScanned);
        Assert.Equal(0, result.SkippedLinks);
    }

    /// <summary>Counts every open through the seam, by path.</summary>
    private List<string> CountOpens()
    {
        List<string> opened = [];
        PlaintextScan.OpenReadForTests = p =>
        {
            opened.Add(p);
            return File.OpenRead(p);
        };
        return opened;
    }

    [Fact]
    public void ALinkToAFileOutside_IsReported_AndNeverOpened()
    {
        var root = NewRoot();
        var outside = Put(Path.GetDirectoryName(root)!, "outside.txt", Value);
        if (!Link(() => File.CreateSymbolicLink(Path.Combine(root, "link.txt"), outside)))
            return;
        var opened = CountOpens();

        Expect(Scan(root), "outside file link", 0, 0, 0, Problem(root, "link.txt", PlaintextScan.LinkOutside));
        Assert.Empty(opened);
    }

    [Fact]
    public void ALinkToAFolderOutside_IsReported()
    {
        var root = NewRoot();
        var outside = Path.Combine(Path.GetDirectoryName(root)!, "outside");
        Put(outside, "a.txt", Value);
        if (!Link(() => Directory.CreateSymbolicLink(Path.Combine(root, "dirlink"), outside)))
            return;

        Expect(Scan(root), "outside folder link", 0, 0, 0, Problem(root, "dirlink", PlaintextScan.LinkOutside));
    }

    [Fact]
    public void AChainOfLinks_ToAFileOutside_IsReportedAtEachLink()
    {
        var root = NewRoot();
        var outside = Put(Path.GetDirectoryName(root)!, "outside.txt", Value);
        if (!Link(() => File.CreateSymbolicLink(Path.Combine(root, "b.txt"), outside)))
            return;
        Assert.True(Link(() => File.CreateSymbolicLink(Path.Combine(root, "a.txt"), Path.Combine(root, "b.txt"))));

        Expect(Scan(root), "chain", 0, 0, 0,
            Problem(root, "a.txt", PlaintextScan.LinkOutside), Problem(root, "b.txt", PlaintextScan.LinkOutside));
    }

    [Fact]
    public void ALinkInside_IsCounted_AndItsTargetScannedOnce()
    {
        var root = NewRoot();
        Put(root, "real.txt", Value);
        if (!Link(() => File.CreateSymbolicLink(Path.Combine(root, "link.txt"), Path.Combine(root, "real.txt"))))
            return;

        Expect(Scan(root), "inside link", 1, 1, 0, Hit(root, "real.txt", 1));
    }

    [Fact(Timeout = 30_000)]
    public async Task ALinkToTheRoot_IsNotFollowed()
    {
        var root = NewRoot();
        Put(root, "a.txt", Value);
        if (!Link(() => Directory.CreateSymbolicLink(Path.Combine(root, "loop"), root)))
            return;

        var result = await Task.Run(() => Scan(root));

        Expect(result, "loop", 1, 1, 0, Hit(root, "a.txt", 1));
    }

    /// <summary>PR #525 r1 (GLM): a junction (a mount point) is a link (LinkTarget non-null); mklink /J needs no privilege.</summary>
    private static void Junction(string link, string target)
    {
        var start = new ProcessStartInfo("cmd.exe") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in new[] { "/c", "mklink", "/J", link, target })
            start.ArgumentList.Add(a);
        using var cmd = Process.Start(start)!;
        cmd.StandardOutput.ReadToEnd();
        cmd.StandardError.ReadToEnd();
        cmd.WaitForExit();
        Assert.True(cmd.ExitCode == 0 && Directory.Exists(link), "mklink /J");
    }

    [Fact]
    public void Junctions_InsideAreCounted_OutsideAreReported_OnWindows()
    {
        if (!OperatingSystem.IsWindows())
            return;
        var root = NewRoot();
        Put(root, "in/a.txt", Value);
        var outside = Path.Combine(Path.GetDirectoryName(root)!, "outside");
        Put(outside, "b.txt", Value);
        Junction(Path.Combine(root, "j-in"), Path.Combine(root, "in"));
        Junction(Path.Combine(root, "j-out"), outside);

        Expect(Scan(root), "junctions", 1, 1, 0, Hit(root, "in/a.txt", 1), Problem(root, "j-out", PlaintextScan.LinkOutside));
    }

    [Fact]
    public void ADanglingLink_IsLinkUnresolved()
    {
        var root = NewRoot();
        if (!Link(() => File.CreateSymbolicLink(Path.Combine(root, "dangling.txt"), Path.Combine(root, "missing.txt"))))
            return;

        Expect(Scan(root), "dangling", 0, 0, 0, Problem(root, "dangling.txt", PlaintextScan.LinkUnresolved));
    }

    [Fact]
    public void ALinkIntoGitObjects_IsReported_AndNeverOpened()
    {
        var root = NewRoot();
        var heads = GitDir(root, ".git");
        var target = Put(root, ".git/objects/x", Value);
        if (!Link(() => File.CreateSymbolicLink(Path.Combine(root, "l.txt"), target)))
            return;
        var opened = CountOpens();

        Expect(Scan(root), "link into objects", heads, 0, 1, Problem(root, "l.txt", PlaintextScan.LinkIntoGitObjects));
        Assert.True(!opened.Any(p => p.EndsWith(Path.Combine("objects", "x"), StringComparison.Ordinal)), "objects/x opened");
    }

    [Fact]
    public void ALinkIntoGitObjects_SpelledInUpperCase_IsReported_OnWindowsAndMacOS()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS())
            return;
        var root = NewRoot();
        var heads = GitDir(root, ".git");
        Put(root, ".git/objects/x", Value);
        if (!Link(() => File.CreateSymbolicLink(Path.Combine(root, "l.txt"), Path.Combine(root, ".git", "OBJECTS", "x"))))
            return;

        Expect(Scan(root), "upper-case link into objects", heads, 0, 1, Problem(root, "l.txt", PlaintextScan.LinkIntoGitObjects));
    }

    [Fact]
    public void ALinkToGitsConfig_IsCounted_AndConfigScannedOnce()
    {
        var root = NewRoot();
        var heads = GitDir(root, ".git");
        var target = Put(root, ".git/config", Value);
        if (!Link(() => File.CreateSymbolicLink(Path.Combine(root, "l.txt"), target)))
            return;

        Expect(Scan(root), "link to .git/config", 1 + heads, 1, 0, Hit(root, ".git/config", 1));
    }

    [Fact]
    public void JsonStringsThatDontDecode_AreNotJson()
    {
        var root = NewRoot();
        Put(root, "a.json", $"{{\"k\":\"{Bs}uD800Kv8-moth-R{Bs}u0061in-27\"}}");
        Put(root, "b.json", $"{{\"{Bs}uDC00x\":1}}");

        Expect(Scan(root), "surrogates", 2, 0, 0,
            Problem(root, "a.json", PlaintextScan.NotJson), Hit(root, "a.json", 1), Problem(root, "b.json", PlaintextScan.NotJson));
    }

    [Fact]
    public void ANameThatIsntUtf8_CouldNotBeExamined_OnLinux()
    {
        if (!OperatingSystem.IsLinux() || !File.Exists("/bin/sh"))
            return;
        var root = NewRoot();
        var start = new ProcessStartInfo("/bin/sh") { WorkingDirectory = root };
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add("printf x > \"$(printf '\\377').txt\"");
        using (var sh = Process.Start(start)!)
        {
            sh.WaitForExit();
            Assert.Equal(0, sh.ExitCode);
        }
        try
        {
            var name = Assert.Single(Directory.GetFileSystemEntries(root));

            Expect(Scan(root), "non-UTF-8 name", 0, 0, 0, (name, 0, null, PlaintextScan.CouldNotExamine));
        }
        finally
        {
            // .NET can't name the file to delete it (its listed name is lossy), so the shell removes it.
            var remove = new ProcessStartInfo("/bin/sh") { WorkingDirectory = root };
            remove.ArgumentList.Add("-c");
            remove.ArgumentList.Add("rm -f \"$(printf '\\377').txt\"");
            using var rm = Process.Start(remove)!;
            rm.WaitForExit();
        }
    }

    [Fact]
    public void ALinkLoop_IsLinkUnresolved()
    {
        var root = NewRoot();
        if (!Link(() => File.CreateSymbolicLink(Path.Combine(root, "l1"), Path.Combine(root, "l2"))))
            return;
        Assert.True(Link(() => File.CreateSymbolicLink(Path.Combine(root, "l2"), Path.Combine(root, "l1"))));

        Expect(Scan(root), "loop links", 0, 0, 0,
            Problem(root, "l1", PlaintextScan.LinkUnresolved), Problem(root, "l2", PlaintextScan.LinkUnresolved));
    }

    [Fact]
    public void ASocket_IsNotRegular_AndNeverOpened_OnUnix()
    {
        if (OperatingSystem.IsWindows())
            return;
        var root = ShortFolder();
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(Path.Combine(root, "sock")));
        var opened = CountOpens();

        Expect(Scan(root), "socket", 0, 0, 0, Problem(root, "sock", PlaintextScan.NotRegular));
        Assert.Empty(opened);
    }

    [Fact]
    public void AnEntryDeletedAfterTheListing_HasVanished()
    {
        var root = NewRoot();
        Put(root, "a.txt", Value);
        var gone = Put(root, "gone.txt", Value);
        PlaintextScan.OpenReadForTests = p =>
        {
            if (p.EndsWith("a.txt", StringComparison.Ordinal))
                File.Delete(gone);
            return File.OpenRead(p);
        };

        Expect(Scan(root), "gone", 1, 0, 0, Hit(root, "a.txt", 1), Problem(root, "gone.txt", PlaintextScan.Vanished));
    }

    [Fact]
    public void AFileDeletedBeforeItsOpen_HasVanished()
    {
        var root = NewRoot();
        Put(root, "a.txt", Value);
        PlaintextScan.OpenReadForTests = p => throw new FileNotFoundException("x");

        Expect(Scan(root), "deleted before open", 0, 0, 0, Problem(root, "a.txt", PlaintextScan.Vanished));
    }

    [Fact]
    public void AFolderGoneBeforeItsListing_HasVanished()
    {
        var root = NewRoot();
        Put(root, "sub/a.txt", Value);
        PlaintextScan.ListForTests = folder => Path.GetFileName(folder) == "sub"
            ? throw new DirectoryNotFoundException("x")
            : Directory.GetFileSystemEntries(folder).Select(e => Path.GetFileName(e));

        Expect(Scan(root), "folder gone", 0, 0, 0, Problem(root, "sub", PlaintextScan.Vanished));
    }

    [Fact]
    public void GitDirectories_AreKnownByHeadAndRefs_WhateverTheirName()
    {
        var root = NewRoot();
        var heads = GitDir(root, "p.git") + GitDir(root, ".git") + GitDir(root, ".git/modules/m");
        Put(root, "p.git/objects/x", Value);
        Put(root, "p.git/config", Value);
        Put(root, ".git/modules/m/objects/x", Value);
        Put(root, "notgit/objects/x", Value);

        Expect(Scan(root), "git directories", 2 + heads, 0, 2, Hit(root, "p.git/config", 1), Hit(root, "notgit/objects/x", 1));
    }

    [Fact]
    public void ARootInsideASubmodulesGitDirectory_SkipsItsObjects()
    {
        var root = Path.Combine(NewRoot(), ".git", "modules", "m");
        var heads = GitDir(root, ".");
        Put(root, "objects/x", Value);
        Put(root, "config", Value);

        Expect(Scan(root), "root .git/modules/m", 1 + heads, 0, 1, Hit(root, "config", 1));
    }

    [Fact]
    public void ALinkedObjectsFolder_IsCountedNotFollowed_OnUnix()
    {
        if (OperatingSystem.IsWindows())
            return;
        var root = NewRoot();
        var heads = GitDir(root, ".git");
        var outside = Path.Combine(Path.GetDirectoryName(root)!, "store");
        Put(outside, "x", Value);
        Directory.CreateSymbolicLink(Path.Combine(root, ".git", "objects"), outside);

        Expect(Scan(root), "alternate store", heads, 0, 1);
    }

    [Fact]
    public void EmptyAndBlankJson_HideNothing()
    {
        var root = NewRoot();
        Put(root, "empty.json", []);
        Put(root, "blank.json", "  \n");

        Expect(Scan(root), "empty json", 2, 0, 0);
    }

    [Fact]
    public void AFileRoot_IsScannedAlone_OneReportPerLine()
    {
        var root = NewRoot();
        var file = Put(root, "a.txt", "a\nb\nKv8-moth-Rain-27 and Kv8-moth-Rain-27\nd\nKv8-moth-Rain-27\n");

        var result = PlaintextScan.Scan(file, PlaintextScan.ResolveRoot(file), _m.Matcher);

        Expect(result, "file root", 1, 0, 0, (file, 3, "db", null), (file, 5, "db", null));
    }

    [Fact]
    public void ALinkGivenAsTheRoot_IsFollowed_AndPathsKeepItsName()
    {
        var target = NewRoot();
        Put(target, "a.txt", Value);
        var link = Path.Combine(_dir, "rootlink-" + Guid.NewGuid().ToString("N"));
        if (!Link(() => Directory.CreateSymbolicLink(link, target)))
            return;

        Expect(Scan(link), "link root", 1, 0, 0, Hit(link, "a.txt", 1));
    }

    [Fact]
    public void ADecodedHit_IsReportedOnlyForATokenTheRawScanMissed()
    {
        var root = NewRoot();
        Put(root, "a.yaml", "x: 1\na: 'it''s-Kv8-moth-27'\ny: 2\nb: it's-Kv8-moth-27\n");

        Expect(Scan(root), "D3", 1, 0, 0, Hit(root, "a.yaml", 4, "quoted"));
    }

    /// <summary>#538: a value as it is and one with backslash escapes are both reported, once each.</summary>
    [Fact]
    public void APlainAndAnEscapedSpelling_AreBothReported()
    {
        var root = NewRoot();
        Put(root, "a.yaml", $"x: 1\na: \"Kv8-moth-R{Bs}x61in-27\"\ny: 2\nb: Kv8-moth-Rain-27\n");
        Put(root, "b.env", $"A=\"Kv8-moth-R{Bs}x61in-27\"\nB=Kv8-moth-Rain-27\n");

        Expect(Scan(root), "both", 2, 0, 0, Hit(root, "a.yaml", 2), Hit(root, "a.yaml", 4), Hit(root, "b.env", 1), Hit(root, "b.env", 2));
    }

    /// <summary>Escapes are decoded once, whether or not the file parses, as <c>redact</c> does (#539).</summary>
    [Fact]
    public void AValueEscapedTwice_IsNotReported()
    {
        var root = NewRoot();
        Put(root, "a.yaml", $"k: \"Kv8-moth-R{Bs}{Bs}u0061in-27\"\n");
        Put(root, "b.json", $"{{\"k\": \"Kv8-moth-R{Bs}{Bs}u0061in-27\"}}");
        Put(root, "c.txt", $"k: \"Kv8-moth-R{Bs}{Bs}u0061in-27\"\n");

        Expect(Scan(root), "twice", 3, 0, 0);
    }

    [Fact]
    public void CrOnlyFiles_CountLinesOnOneRule()
    {
        var root = NewRoot();
        Put(root, "a.txt", "x\ry\rKv8-moth-Rain-27");
        Put(root, "a.json", $"{{\"x\":1,\r\"y\":2,\r\"k\":\"Kv8-moth-R{Bs}u0061in-27\"}}");

        Expect(Scan(root), "CR only", 2, 0, 0, Hit(root, "a.txt", 3), Hit(root, "a.json", 3));
    }

    [Fact]
    public void Encodings_AreDecodedAsReadAllText()
    {
        var root = NewRoot();
        Put(root, "u8.txt", [0xEF, 0xBB, 0xBF, .. Value]);
        Put(root, "u16le.txt", [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes("k: " + Db)]);
        Put(root, "u16be.txt", [.. Encoding.BigEndianUnicode.GetPreamble(), .. Encoding.BigEndianUnicode.GetBytes("k: " + Db)]);
        Put(root, "u16nobom.txt", Encoding.Unicode.GetBytes("k: " + Db));

        Expect(Scan(root), "encodings", 4, 0, 0, Hit(root, "u8.txt", 1), Hit(root, "u16le.txt", 1), Hit(root, "u16be.txt", 1));
    }

    [Fact]
    public void AMultiLineValue_IsReportedAtItsFirstLine()
    {
        var root = NewRoot();
        Put(root, "pem.txt", "a\nb\nline-one-Kv8\nline-two-Rain");

        Expect(Scan(root), "pem", 1, 0, 0, Hit(root, "pem.txt", 3, "pem"));
    }

    private static string Refusal(string path)
    {
        var e = Assert.Throws<TswapException>(() => PlaintextScan.ResolveRoot(path));
        Assert.Equal(1, e.ExitCode);
        return e.Message;
    }

    [Fact]
    public void RootRefusals()
    {
        var missing = Path.Combine(_dir, "no-such");
        Assert.Equal($"Path not found: {missing}", Refusal(missing));

        var dangling = Path.Combine(_dir, "dangling-root");
        if (Link(() => File.CreateSymbolicLink(dangling, Path.Combine(_dir, "nowhere"))))
            Assert.Equal($"Path not found: {dangling}", Refusal(dangling));
    }

    [Fact]
    public void ASocketRoot_IsRefused_OnUnix()
    {
        if (OperatingSystem.IsWindows())
            return;
        var folder = ShortFolder();
        var path = Path.Combine(folder, "sock");
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(path));

        Assert.Equal($"{path} is not a regular file or folder; nothing was read.", Refusal(path));
    }
}
