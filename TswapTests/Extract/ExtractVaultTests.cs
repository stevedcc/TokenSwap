using System.Text;
using System.Text.Json;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3a (#171), Task 1: the vault in extract (the unlock order, hardening after it, the held vault lines) and dedupe
/// and names against it (D1-D3, D11's reuse lines). Every row asserts that no output holds a value or its base64 (I4).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExtractVaultTests
{
    /// <summary>I4 over one run: no value, no base64 of one, in stdout or stderr.</summary>
    internal static void NoValue((int Exit, string Out, string Err) run, string row, params string[] values)
    {
        foreach (var v in values)
        {
            // PR #530 r1: and the value as --json escapes it (r2: a value with a lone surrogate has no JSON form; skipped).
            foreach (var form in new[] { v, Convert.ToBase64String(Encoding.UTF8.GetBytes(v)), JsonForm(v) }.OfType<string>())
            {
                Assert.True(!run.Out.Contains(form, StringComparison.Ordinal), row + ": stdout holds a value");
                Assert.True(!run.Err.Contains(form, StringComparison.Ordinal), row + ": stderr holds a value");
            }
        }
    }

    /// <summary>The value as --json escapes it, or null for an ill-formed string (a lone surrogate) that has none.</summary>
    private static string? JsonForm(string value)
    {
        try
        {
            return JsonEncodedText.Encode(value).ToString();
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>
    /// I4 over every output of a row (PR #530 r1, MiMo I3): a dry run's text and its --json, stdout and stderr each.
    /// </summary>
    private static void AllOutputs(ScanFixture f, string row, string[] values, params string[] paths)
    {
        NoValue(f.Run(["--dry-run", .. paths]), row, values);
        NoValue(f.Run(["--dry-run", "--json", .. paths]), row + " (json)", values);
    }

    /// <summary>PR #530 r2 (MiMo): I4's check takes a value with a lone surrogate (no JSON form) without throwing.</summary>
    [Fact]
    public void NoValue_TakesALoneSurrogate()
    {
        NoValue((0, "clean", "clean"), "lone surrogate", "ab\uD800cdef");
        Assert.Throws<Xunit.Sdk.TrueException>(() => NoValue((0, "x ab\uD800cdef y", ""), "lone surrogate", "ab\uD800cdef"));
    }

    /// <summary>Records the first time each named seam fires, in order.</summary>
    private sealed class Order
    {
        public readonly List<string> Seen = [];

        public void Add(string what)
        {
            if (!Seen.Contains(what))
                Seen.Add(what);
        }
    }

    /// <summary>The namespace calls of a proved probe, recording <c>probe</c> at its first call.</summary>
    private sealed class RecordingCalls(Order order) : INamespaceCalls
    {
        private readonly FakeNamespaceCalls _inner = FakeNamespaceCalls.Proved();

        public (int Fd, int Errno) PidfdOpenSelf()
        {
            order.Add("probe");
            return _inner.PidfdOpenSelf();
        }

        public (int Result, int Errno) Ioctl(int fd, uint request) => _inner.Ioctl(fd, request);

        public (long Magic, int Errno) FsMagic(int fd) => _inner.FsMagic(fd);

        public (ulong Inode, int Errno) Inode(int fd) => _inner.Inode(fd);

        public void Close(int fd) => _inner.Close(fd);
    }

    /// <summary>Arms the four seams of the order rows on <paramref name="f"/>; the hardening seam asks <paramref name="onHarden"/>.</summary>
    private static Order Arm(ScanFixture f, Action<Order>? onHarden = null)
    {
        var order = new Order();
        f.Machine.Keys.OnChallenge = _ => order.Add("unlock");
        ExtractCommand.Harden = _ =>
        {
            onHarden?.Invoke(order);
            order.Add("harden");
        };
        f.Calls = new RecordingCalls(order);
        ExtractInputs.BufferObserverForTests = _ => order.Add("read");
        return order;
    }

    private static void Disarm(ScanFixture f)
    {
        f.Machine.Keys.OnChallenge = null;
        ExtractInputs.BufferObserverForTests = null;
    }

    [Fact]
    public void Order_UnlockThenHardenThenRead()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: hunter2-long\n");
        var order = Arm(f);
        try
        {
            var run = f.Run("--dry-run", "a.yaml");

            Assert.Equal(0, run.Exit);
            Assert.Equal(["unlock", "harden", "probe", "read"], order.Seen);
            NoValue(run, "order", "hunter2-long");
            AllOutputs(f, "order", ["hunter2-long"], "a.yaml");
        }
        finally
        {
            Disarm(f);
        }
    }

    [Fact]
    public void NonDumpableOnlyAfterTheUnlock()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: hunter2-long\n");
        var unlockedFirst = new List<bool>();
        Arm(f, order => unlockedFirst.Add(order.Seen.Contains("unlock")));
        try
        {
            var run = f.Run("--dry-run", "a.yaml");

            Assert.Equal(0, run.Exit);
            Assert.Equal([true], unlockedFirst);
            AllOutputs(f, "non-dumpable", ["hunter2-long"], "a.yaml");
        }
        finally
        {
            Disarm(f);
        }
    }

    [Fact]
    public void UnfingerprintedVault_Refuses_BeforeAnyRead()
    {
        using var f = new ScanFixture();
        // A record written in format 2 carries no fingerprints.
        File.Delete(Path.Combine(f.Machine.VaultDir!, TswapCore.RecordVaultStore.RecordFormatMarkerFileName));
        f.Machine.Ok("legacy-value-1", "ingest", "legacy");
        f.Write("a.yaml", "password: legacy-value-1\n");
        var order = Arm(f);
        try
        {
            var run = f.Run("--dry-run", "a.yaml");

            Assert.Equal(1, run.Exit);
            Assert.Equal("", run.Out);
            Assert.True(run.Err.Contains("vault reindex", StringComparison.Ordinal), "the reindex refusal");
            Assert.True(run.Err.Contains("'extract' recognises secrets by their fingerprints", StringComparison.Ordinal), "the refusal names extract");
            Assert.DoesNotContain("read", order.Seen);
            Assert.DoesNotContain("harden", order.Seen);
            NoValue(run, "unfingerprinted", "legacy-value-1");
            AllOutputs(f, "unfingerprinted", ["legacy-value-1"], "a.yaml");
        }
        finally
        {
            Disarm(f);
        }
    }

    [Fact]
    public void ADryRunThatCantUnlock_Fails()
    {
        using var f = new ScanFixture(vault: false);
        f.Write("a.yaml", "password: hunter2-long\n");
        var order = Arm(f);
        try
        {
            var run = f.Run("--dry-run", "a.yaml");

            Assert.Equal(1, run.Exit);
            Assert.Equal("", run.Out);
            Assert.DoesNotContain("read", order.Seen);
            NoValue(run, "no vault", "hunter2-long");
            AllOutputs(f, "no vault", ["hunter2-long"], "a.yaml");
        }
        finally
        {
            Disarm(f);
        }
    }

    /// <summary>The JSON report's items with a name, as (name, reused, action, reason).</summary>
    private static List<(string? Name, string? Reused, string Action, string? Reason)> Named(JsonElement report) =>
        [.. ScanFixture.Items(report).Select(i => (
            i.TryGetProperty("name", out var n) ? n.GetString() : null,
            i.TryGetProperty("reused", out var r) ? r.GetString() : null,
            i.GetProperty("action").GetString()!,
            i.TryGetProperty("reason", out var why) ? why.GetString() : null))];

    [Fact]
    public void Reuse_Current()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("hunter2", "ingest", "db-pass");
        f.Write("a.yaml", "password: hunter2\n");

        var run = f.Run("--dry-run", "a.yaml");
        var json = f.Json("a.yaml");

        Assert.Equal(0, run.Exit);
        Assert.Contains("  ✓ line 1  password -> db-pass (already in the vault): would convert", run.Out);
        Assert.Equal([("db-pass", "vault", "converted", null)], Named(json));
        NoValue(run, "current", "hunter2");
        AllOutputs(f, "current", ["hunter2"], "a.yaml");
    }

    [Fact]
    public void Reuse_Previous()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("hunter2", "ingest", "db-pass");
        f.Machine.Ok("Zq9-the-new-one", "ingest", "--rotate", "db-pass");
        f.Write("a.yaml", "password: hunter2\n");

        var run = f.Run("--dry-run", "a.yaml");
        var json = f.Json("a.yaml");

        Assert.Equal(0, run.Exit);
        Assert.Contains("  ✓ line 1  password -> db-pass:previous (already in the vault as the value before db-pass's last rotation): would convert", run.Out);
        Assert.Equal([("db-pass", "previous", "converted", null)], Named(json));
        NoValue(run, "previous", "hunter2", "Zq9-the-new-one");
        AllOutputs(f, "previous", ["hunter2", "Zq9-the-new-one"], "a.yaml");
    }

    [Fact]
    public void Reuse_Burned()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("hunter2", "ingest", "db-pass");
        f.Machine.Ok("", "burn", "db-pass", "test");
        f.Write("a.yaml", "password: hunter2\n");

        var run = f.Run("--dry-run", "a.yaml");

        Assert.Equal(0, run.Exit);
        Assert.Contains("  ✓ line 1  password -> db-pass (already in the vault, burned: rotate it): would convert", run.Out);
        NoValue(run, "burned", "hunter2");
        AllOutputs(f, "burned", ["hunter2"], "a.yaml");
    }

    [Fact]
    public void Reuse_SetAside()
    {
        using var f = new ScanFixture();
        SetAsideOn(f, "db-pass", aside: "hunter2-aside", current: "hunter2-current");
        f.Write("a.yaml", "password: hunter2-aside\n");

        var run = f.Run("--dry-run", "a.yaml");
        var json = f.Json("a.yaml");

        Assert.Equal(3, run.Exit);
        Assert.Contains("  ⚠ line 1  password: plaintext secret would be left in place: it is a value a merge set aside on db-pass " +
            "(see 'tswap conflicts db-pass'). Move it out by hand, before anything else reads this file.", run.Out);
        // Not stored, so no name of its own and no reuse; the JSON item names the secret it was set aside on (D11).
        Assert.Equal([("db-pass", null, "left-in-place", "not-storable")], Named(json));
        NoValue(run, "set aside", "hunter2-aside", "hunter2-current");
        AllOutputs(f, "set aside", ["hunter2-aside", "hunter2-current"], "a.yaml");
    }

    /// <summary>
    /// Two machines on one vault folder rotate <paramref name="name"/> concurrently; the
    /// earlier write (<paramref name="aside"/>) is set aside by the merge, B writes the folded record.
    /// </summary>
    internal static void SetAsideOn(ScanFixture f, string name, string aside, string current, bool fold = true)
    {
        const string Copy = ".sync-conflict-20261114-162020-ABCDEF";
        // Later than every write the fixture made, so the HLC orders A and B by these clocks.
        var t0 = ScanFixture.Now.AddHours(1);
        var nowA = t0;
        var nowB = t0;
        var a = f.Machine;
        a.Clock = () => nowA;
        using var b = new FleetMachine("extract-b", a.Keys) { Clock = () => nowB };
        File.WriteAllText(b.ConfigPath, JsonSerializer.Serialize(
            a.Config with { OriginId = TswapCore.RecordVaultStore.NewOriginId(), LastHlc = null }, TswapCore.TswapJsonContext.Default.Config));
        a.Ok("v0-marker-value", "ingest", name);
        a.Ok("", "burn", name, "test");
        var path = RecordFile(a, f.VaultKey, name);
        var v0 = File.ReadAllBytes(path);
        nowA = t0.AddSeconds(16);
        a.Ok(aside, "ingest", "--rotate", name);
        var aBytes = File.ReadAllBytes(path);
        File.WriteAllBytes(path, v0);
        nowB = t0.AddSeconds(20);
        b.Ok(current, "ingest", "--rotate", name);
        File.WriteAllBytes(path + Copy, aBytes);
        nowA = nowB = t0.AddMinutes(1);
        if (fold)
        {
            b.Ok("", "field", "set", name, "note=folded");
            Assert.False(File.Exists(path + Copy));
        }
        a.Clock = () => ScanFixture.Now;
    }

    [Fact]
    public void Reuse_NfcOnly_IsNew()
    {
        using var f = new ScanFixture();
        // The vault holds e-acute as e + U+0301 (NFD); the file holds U+00E9 (NFC). Only NFC makes them equal: not "already stored".
        const string Nfd = "caf\u0065\u0301-Zq9-pass";
        const string Nfc = "caf\u00E9-Zq9-pass";
        f.Machine.Ok(Nfd, "ingest", "db-pass");
        f.Write("a.yaml", $"password: {Nfc}\n");

        var json = f.Json("a.yaml");

        Assert.Equal([("a-password", "new", "converted", null)], Named(json));
        AllOutputs(f, "nfc only", [Nfd, Nfc], "a.yaml");
    }

    [Fact]
    public void Names_CollideWithVaultNames()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("other-Zq9-value", "ingest", "a-password");
        f.Write("a.yaml", "password: x\n");

        var run = f.Run("--dry-run", "a.yaml");
        var json = f.Json("a.yaml");

        Assert.Contains("  ✓ line 1  password -> a-password-2 (new): would convert", run.Out);
        Assert.Equal([("a-password-2", "new", "converted", null)], Named(json));
        NoValue(run, "collision", "other-Zq9-value");
        AllOutputs(f, "collision", ["other-Zq9-value"], "a.yaml");
    }

    [Fact]
    public void Names_DeletedNameIsFree()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("other-Zq9-value", "ingest", "a-password");
        f.Machine.Ok("", "delete", "a-password");
        f.Write("a.yaml", "password: Zq9-deleted-free\n");

        var json = f.Json("a.yaml");

        Assert.Equal([("a-password", "new", "converted", null)], Named(json));
        AllOutputs(f, "deleted name", ["other-Zq9-value", "Zq9-deleted-free"], "a.yaml");
    }

    [Fact]
    public void Reuse_ThenRunReuse()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("hunter2", "ingest", "db-pass");
        f.Write("a.yaml", "password: hunter2\ntoken: hunter2\n");

        var run = f.Run("--dry-run", "a.yaml");
        var json = f.Json("a.yaml");

        Assert.Equal([("db-pass", "vault", "converted", null), ("db-pass", "run", "converted", null)], Named(json));
        Assert.Contains("  ✓ line 2  token -> db-pass (same value as earlier in this run): would convert", run.Out);
        NoValue(run, "vault then run", "hunter2");
        AllOutputs(f, "vault then run", ["hunter2"], "a.yaml");
    }

    [Fact]
    public void Summary_VaultCountOnlyWhenAboveZero()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("hunter2", "ingest", "db-pass");
        f.Write("a.yaml", "password: hunter2\ntoken: hunter2\n");
        f.Write("b.yaml", "password: Zq9-new-value\n");

        var with = f.Run("--dry-run", "a.yaml", "b.yaml");
        var without = f.Run("--dry-run", "b.yaml");

        Assert.Contains("Summary (dry run): 3 would be converted (1 new, 1 same value as earlier in this run, 1 already in the vault), 0 plaintext secrets",
            with.Out);
        Assert.Contains("Summary (dry run): 1 would be converted (1 new, 0 same value as earlier in this run), 0 plaintext secrets", without.Out);
        NoValue(with, "summary", "hunter2", "Zq9-new-value");
        AllOutputs(f, "summary", ["hunter2", "Zq9-new-value"], "a.yaml", "b.yaml");
    }

    [Fact]
    public void Json_ReusedValues()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("hunter2", "ingest", "db-pass");
        f.Machine.Ok("Zq9-old-value", "ingest", "api");
        f.Machine.Ok("Zq9-current-value", "ingest", "--rotate", "api");
        f.Write("a.yaml", "password: hunter2\ntoken: hunter2\nsecret: Zq9-old-value\napi_key: Zq9-brand-new\n");

        var json = f.Json("a.yaml");

        var reused = Named(json).Select(i => i.Reused).ToList();
        Assert.Equal(["vault", "run", "previous", "new"], reused);
        var summary = json.GetProperty("summary");
        Assert.Equal(4, summary.GetProperty("converted").GetInt32());
        Assert.Equal(1, summary.GetProperty("new").GetInt32());
        Assert.Equal(3, summary.GetProperty("reused").GetInt32());
        var text = json.GetRawText();
        foreach (var v in new[] { "hunter2", "Zq9-old-value", "Zq9-current-value", "Zq9-brand-new" })
            Assert.True(!text.Contains(v, StringComparison.Ordinal), "the JSON holds a value");
        AllOutputs(f, "json reused", ["hunter2", "Zq9-old-value", "Zq9-current-value", "Zq9-brand-new"], "a.yaml");
    }

    [Fact]
    public void HeldVaultLines()
    {
        // admin-token and admin-key are names holding admin, a stored value; a conflict on admin-token makes ForSecret's
        // line, a stale copy of admin-key the store's copy note. Both are held, then printed redacted.
        using var f = new ScanFixture();
        f.Machine.Ok("admin", "ingest", "adm");
        SetAsideOn(f, "admin-token", aside: "token-aside-value", current: "token-current-value", fold: false);
        StaleCopy(f, "admin-key");
        f.Write("a.yaml", "replicas: 3\n");

        var run = f.Run("--dry-run", "a.yaml");

        Assert.Equal(0, run.Exit);
        Assert.True(run.Err.Contains("⚠ [REDACTED: adm]-token: two machines changed its value at the same time.", StringComparison.Ordinal),
            "ForSecret's line, redacted");
        Assert.True(run.Err.Contains("('[REDACTED: adm]-key') has a Syncthing conflicted copy", StringComparison.Ordinal), "the copy note, redacted");
        Assert.True(!run.Err.Contains("admin", StringComparison.Ordinal), "a name holding the stored value printed");
        NoValue(run, "held", "admin", "token-aside-value", "token-current-value");
        AllOutputs(f, "held", ["admin", "token-aside-value", "token-current-value"], "a.yaml");

        // The matcher is never built: a truncated record makes ThrowIfAnyUnreadable refuse first.
        f.Machine.Ok("other-Zq9-value", "ingest", "other");
        var other = RecordFile(f.Machine, f.VaultKey, "other");
        File.WriteAllBytes(other, File.ReadAllBytes(other)[..10]);

        var refused = f.Run("--dry-run", "a.yaml");

        Assert.Equal(1, refused.Exit);
        // PR #530 r1 (MiMo M4): the exact line, its count pinned.
        Assert.Contains(TswapCli.Commands.ExtractCommand.WithheldLine("tswap", 4) + "\n", refused.Err);
        Assert.True(!refused.Err.Contains("admin", StringComparison.Ordinal), "a name printed without the matcher");
        Assert.True(!refused.Err.Contains("two machines changed", StringComparison.Ordinal), "a held line printed without the matcher");
        NoValue(refused, "withheld", "admin", "token-aside-value", "token-current-value", "other-Zq9-value");
        AllOutputs(f, "withheld", ["admin", "token-aside-value", "token-current-value", "other-Zq9-value"], "a.yaml");
    }

    /// <summary><paramref name="name"/> rotated (burned first), with a stale copy of its older record left beside it.</summary>
    internal static void StaleCopy(ScanFixture f, string name)
    {
        const string Copy = ".sync-conflict-20261114-162020-ABCDEF";
        f.Machine.Ok("v0-marker-value", "ingest", name);
        f.Machine.Ok("", "burn", name, "test");
        var path = RecordFile(f.Machine, f.VaultKey, name);
        var v0 = File.ReadAllBytes(path);
        f.Machine.Clock = () => ScanFixture.Now.AddSeconds(16);
        f.Machine.Ok("rotated-Zq9-value", "ingest", "--rotate", name);
        f.Machine.Clock = () => ScanFixture.Now;
        File.WriteAllBytes(path + Copy, v0);
    }

    [Fact]
    public void ConflictSummary()
    {
        using var f = new ScanFixture();
        SetAsideOn(f, "db-pass", aside: "hunter2-aside", current: "hunter2-current");
        f.Write("a.yaml", "replicas: 3\n");

        var run = f.Run("--dry-run", "a.yaml");

        Assert.Equal(0, run.Exit);
        Assert.Contains("⚠ 1 secret has a value a merge set aside: db-pass. See 'tswap conflicts'.", run.Err);
        NoValue(run, "summary", "hunter2-aside", "hunter2-current");
        AllOutputs(f, "conflict summary", ["hunter2-aside", "hunter2-current"], "a.yaml");
    }

    [Fact]
    public void ReportRenderedBeforeWrite()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: hunter2-long\n");
        var before = File.ReadAllBytes(path);
        var reads = 0;
        var readsAtRender = -1;
        ExtractInputs.BufferObserverForTests = _ => reads++;
        ReportTemplates.RenderFaultForTests = n =>
        {
            readsAtRender = reads;
            throw new InvalidOperationException("render " + n);
        };
        try
        {
            var run = f.Run("--dry-run", "a.yaml");

            Assert.Equal(1, run.Exit);
            Assert.Equal("", run.Out);
            Assert.Contains(ExtractCommand.InternalError(new InvalidOperationException()), run.Err);
            Assert.Equal(readsAtRender, reads);
            Assert.Equal(before, File.ReadAllBytes(path));
            NoValue(run, "render", "hunter2-long");
        }
        finally
        {
            ExtractInputs.BufferObserverForTests = null;
            ReportTemplates.RenderFaultForTests = null;
        }
        // PR #530 r2 (GLM M4): the other outputs with the fault seam disarmed (the report rendered as usual).
        AllOutputs(f, "render", ["hunter2-long"], "a.yaml");
    }
}
