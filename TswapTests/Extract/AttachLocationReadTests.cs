using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using TswapCore.Fingerprints;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3c (#171): a scan fixture's vault opened read-only as <c>rule add</c> opens it (an <see cref="ExtractVaultView"/>
/// without the attach key), for reading a location through <see cref="AttachLocationRead"/>.
/// </summary>
internal sealed class LocationFixture : IDisposable
{
    public readonly ScanFixture Scan = new();
    private readonly IDisposable _scope = AttachRuleChecks.Scope();

    public string Root => Scan.Root;

    public FakeRulesFileSystem Rules => Scan.Rules;

    public uint Uid = new UnixOwnership().EffectiveUid;

    public string Write(string relative, string text) => Scan.Write(relative, text);

    public string Location(string relative, string keyPart = "token_url@1") => $"{Root}/{relative}#{keyPart}";

    /// <summary>Reads a location; returns the result, or the refusal.</summary>
    public (AttachLocationRead.LocationRead? Read, TswapException? Error) Read(string location)
    {
        using var _ = new RulesSeams(RulesSeams.Fake(Rules), Scan.Calls);
        var ctx = Scan.Machine.Context(new FakeConsole(""), ["extract"]);
        var view = ctx.OpenVault(Scan.VaultKey);
        var keys = FingerprintKeys.Derive(Scan.VaultKey);
        try
        {
            var matcher = FingerprintRedaction.Matcher(ctx, view, keys, "extract rule add", changesFile: false);
            var vault = new ExtractVaultView(view, keys, matcher);
            return (AttachLocationRead.Read(location, Uid, vault, Root, _ => { }), null);
        }
        catch (TswapException ex)
        {
            return (null, ex);
        }
        finally
        {
            keys.Dispose();
            view.Dispose();
        }
    }

    public void Dispose()
    {
        _scope.Dispose();
        Scan.Dispose();
    }
}

/// <summary>Brief B3c (#171), Task 3: the location read once, as root would read it (D5), and the suggestion's conditions.</summary>
[Collection(StaticSeamCollection.Name)]
public sealed class AttachLocationReadTests
{
    private const string Url = AttachRunTests.Url;
    private const string Chart = AttachRunTests.Chart;

    private static string Shown(string location) => OutputRedaction.Path(location).Text;

    private static void Refused((AttachLocationRead.LocationRead? Read, TswapException? Error) r, string expected, string row, params string[] values)
    {
        Assert.True(r.Error is not null, $"{row}: not refused");
        Assert.True(r.Error!.Message == expected, $"{row}: {r.Error.Message}");
        Assert.Equal(1, r.Error.ExitCode);
        foreach (var value in values.Append(Url))
            Assert.False(r.Error.Message.Contains(value, StringComparison.Ordinal), $"{row}: a value in the text");
    }

    private static string CantAttach(string location, string key) =>
        AttachLocationRead.CantAttach(location, ReportTemplates.LocationRefusalTexts[key]);

    [LinuxFact]
    public void Good_ReadsTheValueAndTargets()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml", Chart);
        var (read, error) = f.Read(f.Location("a.yaml"));
        Assert.Null(error);
        Assert.Equal(Url, read!.Value);
        Assert.Equal("token", Assert.Single(read.Targets).KeyPath.Text);
        Assert.DoesNotContain(Url, read.ToString(), StringComparison.Ordinal);
    }

    [LinuxFact]
    public void Reads_Once()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml", Chart);
        CountingFacts? counting = null;
        AttachLocationRead.WrapFactsForTests = inner => counting = new CountingFacts(inner);
        Assert.Null(f.Read(f.Location("a.yaml")).Error);
        Assert.Equal(1, counting!.OpenReads);

        var facts = new PinnedFileFacts("/x/a.yaml", Encoding.ASCII.GetBytes("k: v\n"), Pinned(), 1000);
        using (facts.OpenRead("/x/a.yaml"))
        {
        }
        Assert.Throws<InvalidOperationException>(() => facts.OpenRead("/x/a.yaml"));
    }

    [Fact]
    public void PinnedFacts_OtherPath()
    {
        var facts = new PinnedFileFacts("/x/a.yaml", Encoding.ASCII.GetBytes("k: v\n"), Pinned(), 1000);
        foreach (var other in new[] { "/x/b.yaml", "/x", "/x/.git", "/x/.tswap/detection.json" })
        {
            Assert.Null(facts.LinkCount(other));
            Assert.Null(facts.FileId(other));
            Assert.Null(facts.Owner(other));
            Assert.Null(facts.Mode(other));
            Assert.Null(facts.EntryType(other));
            Assert.Null(facts.RealPath(other));
            Assert.True(facts.IsLink(other));
            Assert.True(facts.IsReadOnlyAttribute(other));
            Assert.Throws<InvalidOperationException>(() => facts.OpenRead(other));
        }
        Assert.Equal(1000u, facts.EffectiveUid);
        Assert.Equal(ExtractEntryType.Regular, facts.EntryType("/x/a.yaml"));
        Assert.Equal("/x/a.yaml", facts.RealPath("/x/a.yaml"));
        Assert.Equal(1L, facts.LinkCount("/x/a.yaml"));
        Assert.False(facts.IsLink("/x/a.yaml") || facts.IsReadOnlyAttribute("/x/a.yaml"));
    }

    private static AttachLocationRead.Statx Pinned() => new(0x30F, 1, 1000, 0x81A4, 42, 5, 8, 1);

    [LinuxFact]
    public void Fifo_NoHang()
    {
        using var f = new LocationFixture();
        var path = Path.Combine(f.Root, "a.yaml");
        Assert.Equal(0, mkfifo(path, 0x1A4));
        var opened = UseOpenSeam(_ => { });
        Refused(f.Read(f.Location("a.yaml")), AttachLocationRead.NotRegular(f.Location("a.yaml")), "fifo");
        Assert.Equal(0, opened());
    }

    [LinuxFact]
    public void Device_And_Socket()
    {
        using var f = new LocationFixture();
        var opened = UseOpenSeam(_ => { });
        Refused(f.Read("/dev/null#token_url@1"), AttachLocationRead.NotRegular("/dev/null#token_url@1"), "device");
        var socketPath = Path.Combine(f.Root, "s.yaml");
        using (var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified))
        {
            socket.Bind(new UnixDomainSocketEndPoint(socketPath));
            Refused(f.Read(f.Location("s.yaml")), AttachLocationRead.NotRegular(f.Location("s.yaml")), "socket");
        }
        Assert.Equal(0, opened());
    }

    [LinuxFact]
    public void Folder()
    {
        using var f = new LocationFixture();
        Directory.CreateDirectory(Path.Combine(f.Root, "a.yaml"));
        Refused(f.Read(f.Location("a.yaml")), AttachLocationRead.NotRegular(f.Location("a.yaml")), "folder");
    }

    [LinuxFact]
    public void Symlink()
    {
        using var f = new LocationFixture();
        f.Write("real.yaml", Chart);
        File.CreateSymbolicLink(Path.Combine(f.Root, "a.yaml"), Path.Combine(f.Root, "real.yaml"));
        Refused(f.Read(f.Location("a.yaml")), AttachLocationRead.NotRealPath(f.Location("a.yaml")), "symlink");
    }

    [LinuxFact]
    public void HardLinked()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml", Chart);
        Assert.Equal(0, link(Path.Combine(f.Root, "a.yaml"), Path.Combine(f.Root, "b.yaml")));
        Refused(f.Read(f.Location("a.yaml")), AttachLocationRead.NotRead(f.Location("a.yaml"),
            ReportTemplates.FileReason(InputReasons.HardLink, null)), "hard link");
    }

    [LinuxFact]
    public void Oversized()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml", Chart + "# " + new string('x', (int)ExtractInputs.MaxFileBytes) + "\n");
        Refused(f.Read(f.Location("a.yaml")), AttachLocationRead.NotRead(f.Location("a.yaml"),
            ReportTemplates.FileReason(InputReasons.TooLarge, null)), "oversized");
    }

    [LinuxFact]
    public void OtherOwner()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml", Chart);
        f.Uid += 1;
        Refused(f.Read(f.Location("a.yaml")), AttachLocationRead.NotRead(f.Location("a.yaml"),
            ReportTemplates.FileReason(InputReasons.NotOwner, null)), "other owner");
    }

    [LinuxFact]
    public void NotItsRealPath()
    {
        using var f = new LocationFixture();
        f.Write("real/a.yaml", Chart);
        Directory.CreateSymbolicLink(Path.Combine(f.Root, "linked"), Path.Combine(f.Root, "real"));
        Refused(f.Read(f.Location("linked/a.yaml")), AttachLocationRead.NotRealPath(f.Location("linked/a.yaml")), "folder link");
    }

    [LinuxFact]
    public void ParentSwapped()
    {
        using var f = new LocationFixture();
        f.Write("app/a.yaml", Chart);
        var app = Path.Combine(f.Root, "app");
        UseOpenSeam(_ =>
        {
            Directory.Move(app, app + ".old");
            Directory.CreateSymbolicLink(app, app + ".old");
        });
        Refused(f.Read(f.Location("app/a.yaml")), AttachLocationRead.NotRegular(f.Location("app/a.yaml")), "parent swapped");
    }

    [LinuxFact]
    public void DeletedAfterOpen()
    {
        using var f = new LocationFixture();
        var path = f.Write("a.yaml", Chart);
        AttachLocationRead.Calls = new SeamCalls(AttachLocationRead.Calls)
        {
            AfterOpen = () =>
            {
                File.Delete(path);
                File.WriteAllText(path, Chart);
            },
        };
        Refused(f.Read(f.Location("a.yaml")), AttachLocationRead.NotRegular(f.Location("a.yaml")), "deleted after open");
    }

    [LinuxFact]
    public void HelmTemplate()
    {
        using var f = new LocationFixture();
        f.Write("chart/Chart.yaml", "name: x\n");
        f.Write("chart/templates/a.yaml", Chart);
        Refused(f.Read(f.Location("chart/templates/a.yaml")), AttachLocationRead.NotRead(f.Location("chart/templates/a.yaml"),
            ReportTemplates.FileReason(InputReasons.HelmTemplate, null)), "helm");
    }

    [LinuxFact]
    public void ConfigLike()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml.orig", Chart);
        Refused(f.Read(f.Location("a.yaml.orig")), AttachLocationRead.NotRead(f.Location("a.yaml.orig"),
            ReportTemplates.FileReason(InputReasons.ConfigLike, null)), "config-like");
    }

    [LinuxFact]
    public void ExcludedPath()
    {
        using var f = new LocationFixture();
        f.Write("excluded.yaml", Chart);
        f.Rules.WithFile("{\"exclude_paths\": [\"excluded.yaml\"]}");
        Refused(f.Read(f.Location("excluded.yaml")), AttachLocationRead.NotRead(f.Location("excluded.yaml"),
            ReportTemplates.FileReason(InputReasons.Excluded, null)), "excluded");
    }

    [LinuxFact]
    public void Marker()
    {
        foreach (var marker in new[] { "x", "x:previous", "x:discarded" })
        {
            using var f = new LocationFixture();
            f.Write("a.yaml", $"token: q9z-secret-1\ntoken_url: \"\"  # tswap: {marker}\n");
            Refused(f.Read(f.Location("a.yaml")), AttachLocationRead.MarkerRefusal(f.Location("a.yaml")), marker);
        }
    }

    [LinuxFact]
    public void NotInFile()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml", Chart);
        Refused(f.Read(f.Location("a.yaml", "token_host@1")), CantAttach(f.Location("a.yaml", "token_host@1"), "not-in-file"), "not in file");
    }

    [LinuxFact]
    public void NotSettingKey()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml", "token: q9z-secret-1\nhome_url: " + Url + "\n");
        Refused(f.Read(f.Location("a.yaml", "home_url@1")), CantAttach(f.Location("a.yaml", "home_url@1"), "not-a-setting-key"), "not a setting key");
    }

    [LinuxFact]
    public void NoShape()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml", "token: q9z-secret-1\ntoken_url: not a url at all\n");
        Refused(f.Read(f.Location("a.yaml")), CantAttach(f.Location("a.yaml"), "no-shape"), "no shape");
    }

    [LinuxFact]
    public void NeverSuggest_Vault()
    {
        var rows = new (string Name, Action<LocationFixture> Plant, string File)[]
        {
            ("stored", f => f.Scan.Machine.Ok(Url, "ingest", "stored-url"), Chart),
            ("contains", f => f.Scan.Machine.Ok("auth.example.com", "ingest", "stored-host"), Chart),
            ("percent-encoded", f => f.Scan.Machine.Ok("zq9-p", "ingest", "stored-p"),
                "token: q9z-secret-1\ntoken_url: https://auth.example.com/zq9%2Dp\n"),
            ("f-hit", _ => { }, "token: q9z-secret-1\ntoken_url: " + Url + "\npassword: " + Url + "\n"),
            ("key", f => f.Scan.Machine.Ok("zq9keyname", "ingest", "stored-key"), "zq9keyname:\n  token: q9z-secret-1\n  token_url: " + Url + "\n"),
        };
        foreach (var (name, plant, file) in rows)
        {
            using var f = new LocationFixture();
            plant(f);
            f.Write("a.yaml", file);
            var keyPart = name == "key" ? "zq9keyname.token_url@1" : "token_url@1";
            var r = f.Read(f.Location("a.yaml", keyPart));
            Assert.True(r.Error is not null, $"{name}: not refused");
            Assert.True(r.Error!.Message.EndsWith(": " + ReportTemplates.LocationRefusalTexts["never-suggest"] + ". Nothing was recorded.",
                StringComparison.Ordinal), $"{name}: {r.Error.Message}");
        }
    }

    [LinuxFact]
    public void ValidateValue()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml", Chart);
        AttachLocationRead.ValidateValue = _ => "refused";
        Refused(f.Read(f.Location("a.yaml")), CantAttach(f.Location("a.yaml"), "field-value"), "field value");
    }

    [LinuxTheory]
    [InlineData(false)]
    [InlineData(true)]
    public void RepositoryWordsIgnored(bool symlinked)
    {
        const string File1 = "zzword: q9z-secret-1\nzzword_url: " + Url + "\n";
        using var f = new LocationFixture();
        if (symlinked)
        {
            // (b) MiMo r2 I2: LoadRepository refuses a symlinked detection.json, so opening it at all would fail the read.
            f.Write("words.json", "{\"key_words\": [\"zzword\"]}");
            Directory.CreateDirectory(Path.Combine(f.Root, ".tswap"));
            File.CreateSymbolicLink(Path.Combine(f.Root, ".tswap", "detection.json"), Path.Combine(f.Root, "words.json"));
        }
        else
        {
            // (a) a K hit only through the repository's key_words.
            f.Write(".tswap/detection.json", "{\"key_words\": [\"zzword\"]}");
        }
        f.Write("a.yaml", File1);
        var r = f.Read(f.Location("a.yaml", "zzword_url@1"));
        Assert.DoesNotContain("is a symlink", r.Error?.Message ?? "", StringComparison.Ordinal);
        Refused(r, CantAttach(f.Location("a.yaml", "zzword_url@1"), "not-a-setting-key"), symlinked ? "symlink" : "regular");
    }

    [LinuxFact]
    public void Targets_NoEntryYet()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml", "token: q9z-secret-1\ntoken_url: " + Url + "\ntoken_old: q9z-secret-1\ntoken_b: \"\"  # tswap: absent-secret\n");
        var (read, error) = f.Read(f.Location("a.yaml"));
        Assert.Null(error);
        Assert.Equal("token", Assert.Single(read!.Targets).KeyPath.Text);
    }

    [LinuxFact]
    public void PlannedDisposed()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml", Chart);
        PlannedIndex? planned = null;
        AttachLocationRead.ResultObserverForTests = r => planned = r.Planned;
        Assert.Null(f.Read(f.Location("a.yaml")).Error);
        Assert.True(planned is { Disposed: true }, "the scan's planned index was disposed");
    }

    [LinuxFact]
    public void BufferZeroed()
    {
        using var f = new LocationFixture();
        f.Write("a.yaml", Chart);
        var buffers = new List<byte[]>();
        AttachLocationRead.BufferObserverForTests = buffers.Add;
        Assert.Null(f.Read(f.Location("a.yaml")).Error);
        Assert.True(buffers.Count == 1 && buffers[0].All(b => b == 0), "the read buffer was zeroed");
    }

    /// <summary>The open seam: the real calls, running <paramref name="atOpen"/> before each open; returns the open count.</summary>
    private static Func<int> UseOpenSeam(Action<string> atOpen)
    {
        var seam = new SeamCalls(AttachLocationRead.Calls) { BeforeOpen = atOpen };
        AttachLocationRead.Calls = seam;
        return () => seam.Opens;
    }

    private sealed class SeamCalls(AttachLocationRead.ILocationCalls inner) : AttachLocationRead.ILocationCalls
    {
        public Action<string>? BeforeOpen;
        public Action? AfterOpen;
        public int Opens;

        public string? RealPath(string path) => inner.RealPath(path);

        public AttachLocationRead.Statx? StatxPath(string path) => inner.StatxPath(path);

        public int Open(string path, int flags)
        {
            Opens++;
            BeforeOpen?.Invoke(path);
            var fd = inner.Open(path, flags);
            AfterOpen?.Invoke();
            return fd;
        }

        public AttachLocationRead.Statx? StatxFd(int fd) => inner.StatxFd(fd);

        public string? ReadLink(string path) => inner.ReadLink(path);

        public int Read(int fd, Span<byte> into) => inner.Read(fd, into);

        public void Close(int fd) => inner.Close(fd);
    }

    private sealed class CountingFacts(IExtractFileFacts inner) : IExtractFileFacts
    {
        public int OpenReads;

        public long? LinkCount(string path) => inner.LinkCount(path);

        public (ulong Volume, ulong Index)? FileId(string path) => inner.FileId(path);

        public uint? Owner(string path) => inner.Owner(path);

        public uint EffectiveUid => inner.EffectiveUid;

        public UnixFileMode? Mode(string path) => inner.Mode(path);

        public bool IsReadOnlyAttribute(string path) => inner.IsReadOnlyAttribute(path);

        public bool IsLink(string path) => inner.IsLink(path);

        public ExtractEntryType? EntryType(string path) => inner.EntryType(path);

        public string? RealPath(string path) => inner.RealPath(path);

        public Stream OpenRead(string path)
        {
            OpenReads++;
            return inner.OpenRead(path);
        }
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int mkfifo(string path, uint mode);

    [DllImport("libc", SetLastError = true)]
    private static extern int link(string from, string to);
}
