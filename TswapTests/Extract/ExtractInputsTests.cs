using System.Runtime.InteropServices;
using SecretLocator;
using TswapCli;
using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief T72b (#171), Task 1: D2's inputs over real temp folders (Unix rows <c>[UnixFact]</c>, the read-only attribute
/// <c>[WindowsFact]</c>), with a facts seam where a row needs one.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExtractInputsTests : IDisposable
{
    private readonly string _root;

    public ExtractInputsTests()
    {
        var temp = Path.Combine(Path.GetTempPath(), "tswap-extract-in-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(temp);
        _root = ExtractFileFacts.Instance.RealPath(temp)!;
    }

    public void Dispose()
    {
        foreach (var dir in Directory.EnumerateDirectories(_root, "*", SearchOption.AllDirectories))
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(dir, (UnixFileMode)0x1C0);
        Directory.Delete(_root, true);
    }

    private string Write(string relative, string text = "k: v\n")
    {
        var path = Path.Combine(_root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
        return path;
    }

    private sealed class Counting
    {
        public int Yaml, Json;
    }

    private (ExtractInputsResult Result, Counting Calls) Run(IExtractFileFacts? facts = null, IReadOnlyList<string>? exclude = null,
        string? cwd = null, params string[] paths)
    {
        var calls = new Counting();
        var inputs = new ExtractInputs(facts ?? ExtractFileFacts.Instance,
            text => { calls.Yaml++; return YamlScalarReader.Read(text); },
            bytes => { calls.Json++; return JsonScalarReader.Read(bytes); });
        cwd ??= _root;
        var resolved = inputs.Resolve(paths, cwd);
        return (inputs.Collect(resolved, cwd, exclude ?? []), calls);
    }

    private static InputEntry Single(ExtractInputsResult result) => Assert.Single(result.Entries);

    private static string? ReasonOf(ExtractInputsResult result, string display) =>
        result.Entries.Single(e => e.DisplayPath == display).Reason;

    [Fact]
    public void Extensions_AreReadAsTheirFormat()
    {
        Write("a.yaml");
        Write("b.YML");
        Write("c.json", "{\"k\": 1}");
        Write("d.JSONC", "{\"k\": 1}");
        var (result, calls) = Run(paths: _root);
        Assert.Equal(["a.yaml", "b.YML", "c.json", "d.JSONC"], result.Entries.Select(e => e.DisplayPath));
        Assert.All(result.Entries, e => Assert.True(e.Read, e.ToString()));
        Assert.Equal([InputFormat.Yaml, InputFormat.Yaml, InputFormat.Json, InputFormat.Json], result.Entries.Select(e => e.Format!.Value));
        Assert.Equal((2, 2), (calls.Yaml, calls.Json));
    }

    [Fact]
    public void GitFolder_InAWalk_IsNeitherReadListedNorCounted()
    {
        Write(".git/config.yaml");
        Write(".Git/other.yaml");
        Write("a.yaml");
        var (result, calls) = Run(paths: _root);
        Assert.Equal(["a.yaml"], result.Entries.Select(e => e.DisplayPath));
        Assert.Equal(0, result.OtherFilesNotRead);
        Assert.Equal(1, calls.Yaml);
    }

    [Fact]
    public void GitFolder_NamedOnTheCommandLine_IsGitFolder()
    {
        var path = Write("x/.git/c.yaml");
        var (result, calls) = Run(paths: path);
        Assert.Equal(InputReasons.GitFolder, Single(result).Reason);
        Assert.Equal(0, calls.Yaml);
    }

    [UnixFact]
    public void Symlinks_NamedOrMet_AreNotRead()
    {
        var target = Write("real/a.yaml");
        File.CreateSymbolicLink(Path.Combine(_root, "link.yaml"), target);
        Directory.CreateDirectory(Path.Combine(_root, "walk"));
        Directory.CreateSymbolicLink(Path.Combine(_root, "walk", "linked"), Path.Combine(_root, "real"));
        var (named, _) = Run(paths: Path.Combine(_root, "link.yaml"));
        Assert.Equal(InputReasons.Symlink, Single(named).Reason);

        var (walked, calls) = Run(paths: Path.Combine(_root, "walk"));
        var entry = Single(walked);
        Assert.Equal(InputReasons.Symlink, entry.Reason);
        Assert.Equal("walk/linked", entry.DisplayPath);
        Assert.Equal(0, calls.Yaml);
    }

    [Fact]
    public void ADanglingLink_IsASymlink()
    {
        // PR #521 review (MiMo r1 F8): a link whose target is gone is still named a link, on every OS.
        var link = Path.Combine(_root, "gone.yaml");
        File.CreateSymbolicLink(link, Path.Combine(_root, "nothing-here.yaml"));
        var (result, _) = Run(paths: link);
        Assert.Equal(InputReasons.Symlink, Single(result).Reason);
    }

    [Fact]
    public void ExcludedFolder_IsListedOnce_AndNotDescendedInto()
    {
        Write("node_modules/a/b.yaml");
        Write("node_modules/c.yaml");
        var (result, calls) = Run(exclude: ["node_modules/**"], paths: _root);
        var entry = Single(result);
        Assert.Equal("node_modules/", entry.DisplayPath);
        Assert.Equal(InputReasons.Excluded, entry.Reason);
        Assert.Equal(0, calls.Yaml);
    }

    [Fact]
    public void ANamedFolder_AnExcludedFolderMatches_IsListedOnce()
    {
        // PR #521 review (GLM r1 M-2).
        Write("node_modules/a/b.yaml");
        foreach (var named in new[] { Path.Combine(_root, "node_modules"), Path.Combine(_root, "node_modules") + Path.DirectorySeparatorChar })
        {
            // With and without a trailing separator (GLM r2 M-4: DisplayFor takes the folder's own name either way).
            var (result, calls) = Run(exclude: ["node_modules/**"], paths: named);
            var entry = Single(result);
            Assert.Equal(("node_modules/", InputReasons.Excluded), (entry.DisplayPath, entry.Reason));
            Assert.Equal(0, calls.Yaml);
        }
    }

    [Fact]
    public void AnEmptyPath_IsTheMissingPathRefusal()
    {
        // PR #521 review (GLM r1 M-4): Path.GetFullPath("") throws; it must be D2's refusal, not D12's internal error.
        var inputs = new ExtractInputs(ExtractFileFacts.Instance);
        var ex = Assert.Throws<TswapException>(() => inputs.Resolve([""], _root));
        Assert.Equal("'': no such file or folder; nothing was read.", ex.Message);
    }

    [Fact]
    public void CrashTemporaries_UpperCaseHexOnly()
    {
        // Two stems: on a case-insensitive volume (macOS, Windows) names differing only in case are one file.
        Write("values.yaml.0123456789AB.tmp");
        Write("other.yaml.0123456789ab.tmp");
        var (result, _) = Run(paths: _root);
        Assert.Equal(InputReasons.CrashTemporary, ReasonOf(result, "values.yaml.0123456789AB.tmp"));
        Assert.Equal(InputReasons.ConfigLike, ReasonOf(result, "other.yaml.0123456789ab.tmp"));
    }

    [Fact]
    public void HelmTemplates_IgnoringCase()
    {
        Write("chart/CHART.YAML", "name: x\n");
        Write("chart/Templates/s.yaml");
        Write("t.tpl");
        var (result, _) = Run(paths: [Path.Combine(_root, "chart", "Templates", "s.yaml"), Path.Combine(_root, "t.tpl")]);
        Assert.All(result.Entries, e => Assert.Equal(InputReasons.HelmTemplate, e.Reason));
        Assert.Equal(2, result.Entries.Count);
    }

    [Fact]
    public void ConfigLike_InAWalk_EachListed()
    {
        string[] names = ["app.toml", ".env", ".env.prod", "values.yaml.bak", "data.jsonl", "c.json5"];
        foreach (var n in names)
            Write(n);
        var (result, calls) = Run(paths: _root);
        Assert.Equal(names.Order(StringComparer.Ordinal), result.Entries.Select(e => e.DisplayPath));
        Assert.All(result.Entries, e => Assert.Equal(InputReasons.ConfigLike, e.Reason));
        Assert.Equal((0, 0), (calls.Yaml, calls.Json));
    }

    [Fact]
    public void ConfigLike_Named_IsConfigLike()
    {
        var (result, _) = Run(paths: Write("app.toml"));
        Assert.Equal(InputReasons.ConfigLike, Single(result).Reason);
    }

    [Fact]
    public void HiddenCiFolders_AreRead()
    {
        string[] names = [".circleci/config.yml", ".github/workflows/ci.yml", ".travis.yml", ".gitlab-ci.yml"];
        foreach (var n in names)
            Write(n);
        var (result, calls) = Run(paths: _root);
        Assert.Equal(names.Order(StringComparer.Ordinal), result.Entries.Select(e => e.DisplayPath));
        Assert.All(result.Entries, e => Assert.True(e.Read));
        Assert.Equal(4, calls.Yaml);
    }

    [WindowsFact]
    public void HiddenAttribute_IsRead()
    {
        var path = Write("h.yaml");
        File.SetAttributes(path, FileAttributes.Hidden);
        var (result, _) = Run(paths: _root);
        Assert.True(Single(result).Read);
    }

    [UnixFact]
    public void UnlistableFolder_IsUnreadable_UnderItsPath()
    {
        if (Environment.IsPrivilegedProcess)
            return;
        Write("locked/a.yaml");
        File.SetUnixFileMode(Path.Combine(_root, "locked"), UnixFileMode.None);
        var (result, _) = Run(paths: _root);
        var entry = Single(result);
        Assert.Equal("locked/", entry.DisplayPath);
        Assert.Equal(InputReasons.Unreadable, entry.Reason);
    }

    [Fact]
    public void OtherExtensions_NamedAreUnsupported_WalkedAreCounted()
    {
        var path = Write("notes.txt");
        var (named, _) = Run(paths: path);
        Assert.Equal(InputReasons.UnsupportedType, Single(named).Reason);
        var (walked, _) = Run(paths: _root);
        Assert.Empty(walked.Entries);
        Assert.Equal(1, walked.OtherFilesNotRead);
    }

    [UnixFact]
    public void HardLink_IsNotRead()
    {
        var path = Write("a.yaml");
        Assert.Equal(0, link(path, Path.Combine(_root, "b.txt")));
        var (result, calls) = Run(paths: path);
        Assert.Equal(InputReasons.HardLink, Single(result).Reason);
        Assert.Equal(0, calls.Yaml);
    }

    [UnixFact]
    public void AnotherUsersFile_IsNotOwner()
    {
        var path = Write("a.yaml");
        var facts = new FakeFacts { OwnerOverride = _ => 4242 };
        var (result, calls) = Run(facts, paths: path);
        Assert.Equal(InputReasons.NotOwner, Single(result).Reason);
        Assert.Equal(0, calls.Yaml);
    }

    [UnixFact]
    public void Mode0400_IsReadOnly()
    {
        var path = Write("a.yaml");
        File.SetUnixFileMode(path, UnixFileMode.UserRead);
        var (result, _) = Run(paths: path);
        Assert.Equal(InputReasons.ReadOnly, Single(result).Reason);
    }

    [WindowsFact]
    public void ReadOnlyAttribute_IsReadOnly()
    {
        var path = Write("a.yaml");
        File.SetAttributes(path, FileAttributes.ReadOnly);
        try
        {
            var (result, _) = Run(paths: path);
            Assert.Equal(InputReasons.ReadOnly, Single(result).Reason);
        }
        finally
        {
            File.SetAttributes(path, FileAttributes.Normal);
        }
    }

    [Fact]
    public void SizeCap_ExactlyFourMiB_IsRead_OneMoreIsTooLarge_BeforeTheParser()
    {
        var exact = Path.Combine(_root, "exact.yaml");
        File.WriteAllText(exact, FlowLine(4_194_304));
        Assert.Equal(4_194_304, new FileInfo(exact).Length);
        var (read, readCalls) = Run(paths: exact);
        Assert.True(Single(read).Read, Single(read).ToString());
        Assert.Equal(1, readCalls.Yaml);

        var over = Path.Combine(_root, "over.yaml");
        File.WriteAllText(over, FlowLine(4_194_305));
        CountingStream? stream = null;
        var facts = new FakeFacts { Open = p => stream = new CountingStream(ExtractFileFacts.Instance.OpenRead(p)) };
        var (result, calls) = Run(facts, paths: over);
        Assert.Equal(InputReasons.TooLarge, Single(result).Reason);
        Assert.Equal(0, calls.Yaml);
        // The size comes from the stream's Length, before the read: not one byte of the file is read.
        Assert.Equal(0, stream!.BytesRead);
    }

    /// <summary>One line <c>k: [x, x, …]</c> of exactly <paramref name="length"/> bytes, ending in a newline.</summary>
    private static string FlowLine(int length)
    {
        var builder = new System.Text.StringBuilder("k: [x");
        while (builder.Length + 3 + 2 <= length)
            builder.Append(", x");
        builder.Append(']');
        while (builder.Length < length - 1)
            builder.Append(' ');
        builder.Append('\n');
        return builder.ToString();
    }

    [Fact]
    public void AFileThatGrows_PastTheCap_IsTooLarge_AndReadsAtMostTheCapPlusOne()
    {
        var path = Write("grow.yaml");
        var stream = new LyingStream(reportedLength: 10, actualLength: 5 * 1024 * 1024);
        var facts = new FakeFacts { Open = _ => stream };
        var (result, calls) = Run(facts, paths: path);
        Assert.Equal(InputReasons.TooLarge, Single(result).Reason);
        Assert.True(stream.BytesRead <= 4_194_305, $"read {stream.BytesRead} bytes");
        Assert.Equal(0, calls.Yaml);
    }

    [Fact]
    public void ARealPathThatCantBeResolved_IsUnreadable()
    {
        var path = Write("a.yaml");
        var facts = new FakeFacts { RealPathOverride = p => p == path ? null : ExtractFileFacts.Instance.RealPath(p) };
        var (result, _) = Run(facts, paths: path);
        Assert.Equal(InputReasons.Unreadable, Single(result).Reason);
    }

    [Fact]
    public void InvalidUtf8_IsNotUtf8()
    {
        var path = Path.Combine(_root, "bad.yaml");
        File.WriteAllBytes(path, [(byte)'k', (byte)':', (byte)' ', 0xC3, 0x28]);
        var (result, calls) = Run(paths: path);
        Assert.Equal(InputReasons.NotUtf8, Single(result).Reason);
        Assert.Equal(0, calls.Yaml);
    }

    [Fact]
    public void AnchoredFlowValue_IsAParseError_WithLineAndColumn()
    {
        var (result, _) = Run(paths: Write("f.yaml", "{a: &x v, b: c}\n"));
        var entry = Single(result);
        Assert.Equal(("parse-error", 1, 11), (entry.Reason, entry.Line, entry.Column));
    }

    [Fact]
    public void NestedTooDeep_IsTooDeep()
    {
        var (result, _) = Run(paths: Write("d.json", new string('[', 65) + new string(']', 65)));
        Assert.Equal("too-deep", Single(result).Reason);
    }

    [UnixFact]
    public void Precedence_FirstRowWins()
    {
        var xml = Write("t.xml");
        File.CreateSymbolicLink(Path.Combine(_root, "l.xml"), xml);
        var big = Path.Combine(_root, "big.tpl");
        File.WriteAllText(big, new string('x', 4_194_305));
        var target = Write("e/target.yaml");
        File.CreateSymbolicLink(Path.Combine(_root, "e", "link.yaml"), target);
        var (result, _) = Run(exclude: ["e/link.yaml"],
            paths: [Path.Combine(_root, "l.xml"), big, Path.Combine(_root, "e", "link.yaml")]);
        Assert.Equal([InputReasons.Symlink, InputReasons.HelmTemplate, InputReasons.Symlink], result.Entries.Select(e => e.Reason));
    }

    [Fact]
    public void AFileReachedTwice_IsJudgedOnce()
    {
        var path = Write("a.yaml");
        var (twice, calls) = Run(paths: [path, path]);
        Assert.Single(twice.Entries);
        Assert.Equal(1, calls.Yaml);
        var (both, bothCalls) = Run(paths: [_root, path]);
        Assert.Single(both.Entries);
        Assert.Equal(1, bothCalls.Yaml);
    }

    [Fact]
    public void AMissingPath_RefusesBeforeAnyRead()
    {
        var path = Write("a.yaml");
        var calls = new Counting();
        var inputs = new ExtractInputs(ExtractFileFacts.Instance, t => { calls.Yaml++; return YamlScalarReader.Read(t); });
        var ex = Assert.Throws<TswapException>(() => inputs.Resolve([path, "nosuch.yaml"], _root));
        Assert.Equal("nosuch.yaml: no such file or folder; nothing was read.", ex.Message);
        Assert.Equal(0, calls.Yaml);
    }

    [UnixFact]
    public void AFifo_NamedOrWalked_IsUnreadable_WithoutAnOpen()
    {
        var fifo = Path.Combine(_root, "x.yaml");
        Assert.Equal(0, mkfifo(fifo, 0x180));
        var opened = 0;
        var facts = new FakeFacts { Open = p => { opened++; return ExtractFileFacts.Instance.OpenRead(p); } };
        var (named, _) = Run(facts, paths: fifo);
        Assert.Equal(InputReasons.Unreadable, Single(named).Reason);
        var (walked, _) = Run(facts, paths: _root);
        Assert.Equal(InputReasons.Unreadable, Single(walked).Reason);
        Assert.Equal(0, opened);
    }

    [Fact]
    public void DisplayPaths_WorkTree_CurrentFolder_OrRealPath()
    {
        Directory.CreateDirectory(Path.Combine(_root, "repo", ".git"));
        var inTree = Write("repo/sub/deep/a.yaml");
        var outside = Write("plain/b.yaml");
        var elsewhere = Write("other/c.yaml");

        var (tree, _) = Run(cwd: Path.Combine(_root, "repo", "sub"), paths: inTree);
        Assert.Equal("sub/deep/a.yaml", Single(tree).DisplayPath);
        Assert.Equal(Path.Combine(_root, "repo"), Single(tree).WorkTreeRoot);

        var (cwd, _) = Run(cwd: _root, paths: outside);
        Assert.Equal("plain/b.yaml", Single(cwd).DisplayPath);
        Assert.Null(Single(cwd).WorkTreeRoot);

        var (both, _) = Run(cwd: Path.Combine(_root, "plain"), paths: elsewhere);
        Assert.Equal(Path.GetFullPath(elsewhere), Single(both).DisplayPath); // the real path, in the OS's own separators
    }

    [Fact]
    public void Bytes_AreZero_AfterJudging_AndAfterAFailedRead()
    {
        var buffers = new List<byte[]>();
        ExtractInputs.BufferObserverForTests = buffers.Add;
        try
        {
            var good = Write("good.yaml", "password: hunter2\n");
            var bad = Path.Combine(_root, "bad.yaml");
            File.WriteAllBytes(bad, [(byte)'k', (byte)':', (byte)' ', 0xC3, 0x28]);
            Run(paths: [good, bad]);
            var throwing = new ExtractInputs(ExtractFileFacts.Instance, _ => throw new InvalidOperationException("reader"));
            var thrower = Write("throws.yaml", "password: hunter2\n");
            Assert.Throws<InvalidOperationException>(() => throwing.Collect(throwing.Resolve([thrower], _root), _root, []));

            Assert.Equal(3, buffers.Count);
            Assert.All(buffers, b => Assert.True(b.All(x => x == 0), "a buffer still holds the file's bytes"));
        }
        finally
        {
            ExtractInputs.BufferObserverForTests = null;
        }
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int mkfifo(string path, uint mode);

    [DllImport("libc", SetLastError = true)]
    private static extern int link(string from, string to);

    /// <summary>The real facts, with single calls replaced.</summary>
    internal sealed class FakeFacts : IExtractFileFacts
    {
        public Func<string, uint?>? OwnerOverride;
        public Func<string, string?>? RealPathOverride;
        public Func<string, Stream>? Open;
        private static readonly ExtractFileFacts Real = ExtractFileFacts.Instance;
        public long? LinkCount(string path) => Real.LinkCount(path);
        public uint? Owner(string path) => OwnerOverride is null ? Real.Owner(path) : OwnerOverride(path);
        public uint EffectiveUid => Real.EffectiveUid;
        public UnixFileMode? Mode(string path) => Real.Mode(path);
        public bool IsReadOnlyAttribute(string path) => Real.IsReadOnlyAttribute(path);
        public bool IsLink(string path) => Real.IsLink(path);
        public ExtractEntryType? EntryType(string path) => Real.EntryType(path);
        public string? RealPath(string path) => RealPathOverride is null ? Real.RealPath(path) : RealPathOverride(path);
        public Stream OpenRead(string path) => Open is null ? Real.OpenRead(path) : Open(path);
    }

    /// <summary>A stream that counts the bytes read through it.</summary>
    private sealed class CountingStream(Stream inner) : Stream
    {
        public long BytesRead { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => inner.CanSeek;
        public override bool CanWrite => false;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = inner.Read(buffer, offset, count);
            BytesRead += n;
            return n;
        }
        public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            if (disposing) inner.Dispose();
            base.Dispose(disposing);
        }
    }

    /// <summary>A stream whose Length says one thing and whose reads give another.</summary>
    private sealed class LyingStream(long reportedLength, long actualLength) : Stream
    {
        public long BytesRead { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => reportedLength;
        public override long Position { get => BytesRead; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = (int)Math.Min(count, actualLength - BytesRead);
            buffer.AsSpan(offset, n).Fill((byte)'x');
            BytesRead += n;
            return n;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
