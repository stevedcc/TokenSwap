using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using Xunit;
using Sweep = TswapCli.LegacyKeySweep;

namespace TswapTests;

/// <summary>
/// Brief T74 task 2, table P3: a 0.3.3 pending config kept the slot's private key in plain text
/// (<c>PendingSlotPrivateKey</c>). 0.3.4 never writes that member (it is <c>JsonIgnore(Always)</c>), strips it from the
/// live <c>config.json</c> and every file beside it whose name starts with <c>config</c> (the sweep), strips it from
/// every backup it makes, and refuses to finish such a request. Secrets in failure texts: never (only names).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public class LegacyPendingKeyTests : IDisposable
{
    private const int SerialA = RecordVaultTestSupport.SerialA;
    private const int SerialB = RecordVaultTestSupport.SerialB;
    private const string Member = "PendingSlotPrivateKey";
    private static readonly DateTimeOffset T0 = new(2026, 12, 4, 10, 0, 0, TimeSpan.Zero);
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode Wide = OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead;

    private readonly SettableClock _clock = new(T0);
    private readonly FleetMachine _approver;
    private readonly FleetMachine _joiner;
    private readonly string _files = Directory.CreateTempSubdirectory("tswap-legacy-").FullName;
    private readonly byte[] _k = SlotKeyPair.Generate().PrivateKey;

    public LegacyPendingKeyTests()
    {
        _approver = new FleetMachine("legacy-approver", SimulatedYubiKeyService.WithKeys(SerialA)) { Tpm = RandomNumberGenerator.GetBytes(32), Time = _clock };
        _approver.Ok("", "init", "--tpm", "--no-password", "--no-recovery");
        _joiner = new FleetMachine("legacy-joiner", SimulatedYubiKeyService.WithKeys(SerialB)) { Time = _clock };
    }

    public void Dispose()
    {
        _approver.Dispose();
        _joiner.Dispose();
        Directory.Delete(_files, true);
    }

    private string F(string name) => Path.Combine(_files, name);
    private string RequestPath => F("request.json");
    private string ApprovePath => F("approve.json");

    // ------------------------------------------------------------------ building 0.3.3 configs

    private static IEnumerable<byte[]> Encodings(byte[] secret)
    {
        yield return secret;
        var b64 = Convert.ToBase64String(secret);
        // The last: base64 as System.Text.Json writes it into a config ('+' escaped), as 0.3.3 wrote the key.
        foreach (var text in new[] { b64, b64.TrimEnd('='), b64.TrimEnd('=').Replace('+', '-').Replace('/', '_'), Convert.ToHexStringLower(secret),
                     Convert.ToHexString(secret), b64.Replace("+", "\\u002B") })
            yield return Encoding.UTF8.GetBytes(text);
    }

    private void AssertNoKey(string path) =>
        Assert.All(Encodings(_k), needle => Assert.False(File.ReadAllBytes(path).AsSpan().IndexOf(needle) >= 0, $"{Path.GetFileName(path)} holds the key"));

    private static bool HasMember(string path) => File.ReadAllText(path).Contains(Member);

    /// <summary>A pending 0.3.4 request turned into what 0.3.3 left: the plain key, no seal or times, and a member from a newer tswap.</summary>
    private JsonObject MakeLegacyPending(bool keepSeal = false)
    {
        var (exit, _, err) = _joiner.Run("", "slot", "request", RequestPath);
        Assert.True(exit == 0, err);
        var node = JsonNode.Parse(_joiner.ConfigText)!.AsObject();
        if (!keepSeal)
        {
            node.Remove("PendingSlotSealedKey");
            node.Remove("PendingRequestCreatedAt");
            node.Remove("PendingRequestValidForSeconds");
        }
        node[Member] = Convert.ToBase64String(_k);
        node["FutureField"] = 1;
        File.WriteAllText(_joiner.ConfigPath, node.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        return node;
    }

    private static JsonObject Without(JsonObject node, string member)
    {
        var copy = node.DeepClone().AsObject();
        copy.Remove(member);
        return copy;
    }

    private static void AssertSameObject(JsonObject expected, string path) =>
        Assert.True(JsonNode.DeepEquals(expected, JsonNode.Parse(File.ReadAllText(path))), $"{Path.GetFileName(path)} isn't the same object without the key");

    private string LegacyJson() => new JsonObject
    {
        ["YubiKeySerials"] = new JsonArray(), ["RedundancyXor"] = "", ["Created"] = "2026-11-01T00:00:00Z",
        ["PendingSlotId"] = Convert.ToBase64String(new byte[16]), [Member] = Convert.ToBase64String(_k), ["FutureField"] = 1,
    }.ToJsonString(new JsonSerializerOptions { WriteIndented = true });

    private string PlantCopy(FleetMachine m, string name, string? content = null, UnixFileMode? mode = null)
    {
        var path = m.PathOf(name);
        File.WriteAllText(path, content ?? LegacyJson());
        if (mode is { } wanted && !OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, wanted);
        return path;
    }

    private void Approve()
    {
        var (exit, _, err) = _approver.Run("", "slot", "approve", RequestPath, ApprovePath);
        Assert.True(exit == 0, err);
    }

    private static string Notice(params string[] paths) => Sweep.LegacyKeysRemovedNotice(paths.Select(Path.GetFullPath));

    // ------------------------------------------------------------------ P3a-P3h through the commands

    [Fact]
    public void P3a_Accept_OfALegacyPendingRequest_StripsTheKey_AndRefuses()
    {
        _joiner.Run("", "slot", "request", RequestPath);
        Approve();
        var legacy = MakeLegacyPendingFromCurrent();
        var approve = File.ReadAllBytes(ApprovePath);
        List<string> calls = [];
        var challenges = _joiner.Keys.Challenges.Count;

        (int Exit, string Out, string Err) run;
        using (SimulatedHardwareService.ObserveCalls((backend, call) => calls.Add($"{backend}:{call}")))
            run = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.NotEqual(0, run.Exit);
        Assert.Contains(SlotCommand.LegacyPendingText("tswap"), run.Err);
        Assert.Contains(Notice(_joiner.ConfigPath), run.Err);
        AssertNoKey(_joiner.ConfigPath);
        AssertSameObject(Without(legacy, Member), _joiner.ConfigPath);
        Assert.True(File.ReadAllBytes(ApprovePath).AsSpan().SequenceEqual(approve), "the approve file changed");
        Assert.Empty(calls);
        Assert.Equal(challenges, _joiner.Keys.Challenges.Count);
    }

    /// <summary>The joiner's current pending config, made legacy (for a flow that approved it first).</summary>
    private JsonObject MakeLegacyPendingFromCurrent()
    {
        var node = JsonNode.Parse(_joiner.ConfigText)!.AsObject();
        node.Remove("PendingSlotSealedKey");
        node.Remove("PendingRequestCreatedAt");
        node.Remove("PendingRequestValidForSeconds");
        node[Member] = Convert.ToBase64String(_k);
        node["FutureField"] = 1;
        File.WriteAllText(_joiner.ConfigPath, node.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        return node;
    }

    [Fact]
    public void P3b_ALiveConfigThatCantBeWritten_Refuses_BeforeAnyCopy()
    {
        _joiner.Run("", "slot", "request", RequestPath);
        Approve();
        MakeLegacyPendingFromCurrent();
        var backup = PlantCopy(_joiner, "config.json.bak-20261101T000000000Z");
        var before = File.ReadAllBytes(backup);
        _joiner.AcceptSeams = new AcceptFileSeams
        {
            Sweep = new LegacyKeySweepSeams { BeforeWrite = p => { if (p == Path.GetFullPath(_joiner.ConfigPath)) throw new IOException("read-only file system"); } },
        };

        var (exit, _, err) = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.NotEqual(0, exit);
        Assert.Contains(Sweep.LegacyPendingNotRemovedText(Path.GetFullPath(_joiner.ConfigPath), "read-only file system"), err);
        Assert.True(File.ReadAllBytes(backup).AsSpan().SequenceEqual(before), "the backup was touched");
    }

    [Fact]
    public void P3c_APlainKeyBesideASealedOne_IsStripped_AndAcceptJoins()
    {
        _joiner.Run("", "slot", "request", RequestPath);
        Approve();
        var node = JsonNode.Parse(_joiner.ConfigText)!.AsObject();
        node[Member] = Convert.ToBase64String(_k);
        File.WriteAllText(_joiner.ConfigPath, node.ToJsonString());

        var (exit, _, err) = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.True(exit == 0, err);
        Assert.Contains(Notice(_joiner.ConfigPath), err);
        AssertNoKey(_joiner.ConfigPath);
        Assert.Null(_joiner.Config.PendingSlotId);
    }

    [Fact]
    public void P3d_EnrolContinuingALegacyRequest_StripsTheKey_AndRefusesWithoutAnSshCall()
    {
        var ssh = new LoopbackSshTransport(_approver, "sudo", "-n", "tswap");
        _joiner.Ssh = ssh;
        ssh.Override = rest => rest is ["slot", "approve", ..] ? new TswapCli.Ssh.SshResult(1, []) : null;
        Assert.NotEqual(0, _joiner.Run("", "slot", "enrol", "--via", "admin@host", "--batch").Exit);
        ssh.Override = null;
        ssh.Calls.Clear();
        MakeLegacyPendingFromCurrent();

        var (exit, _, err) = _joiner.Run("", "slot", "enrol", "--via", "admin@host", "--batch");

        Assert.NotEqual(0, exit);
        Assert.Contains(SlotCommand.LegacyPendingText("tswap"), err);
        Assert.Empty(ssh.Calls);
        AssertNoKey(_joiner.ConfigPath);
    }

    [Fact]
    public void P3e_ARequestOverALegacyConfig_BacksUpTheStrippedConfig()
    {
        var legacy = MakeLegacyPending();

        var (exit, stdout, err) = _joiner.Run("yes\n", "slot", "request", F("request2.json"));

        Assert.True(exit == 0, err);
        Assert.Contains(Notice(_joiner.ConfigPath), err);
        var backup = Assert.Single(_joiner.Backups);
        AssertNoKey(_joiner.ConfigPath);
        AssertNoKey(backup);
        AssertSameObject(Without(legacy, Member), backup);
    }

    [Fact]
    public void P3f_InitOverALegacyConfig_BacksUpTheStrippedConfig()
    {
        var legacy = MakeLegacyPending();

        var (exit, _, err) = _joiner.Run("yes\n", "init", "--yubikey");

        Assert.True(exit == 0, err);
        Assert.Contains(Notice(_joiner.ConfigPath), err);
        var backup = Assert.Single(_joiner.Backups);
        AssertNoKey(backup);
        AssertSameObject(Without(legacy, Member), backup);
    }

    [Fact]
    public void P3h_SlotsAck_StripsTheKey_ThenAcceptRefusesTheRequest()
    {
        _joiner.Run("", "slot", "request", RequestPath);
        Approve();
        MakeLegacyPendingFromCurrent();

        var (_, _, slotsErr) = _joiner.Run("", "slots", "--ack");
        var (acceptExit, _, acceptErr) = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.Contains(Notice(_joiner.ConfigPath), slotsErr);
        Assert.NotEqual(0, acceptExit);
        Assert.Contains(SlotCommand.LegacyPendingText("tswap"), acceptErr);
    }

    // ------------------------------------------------------------------ P3g: no writer writes the member

    [Fact]
    public void P3g_NoConfigWriter_WritesThePlainKey()
    {
        Dictionary<string, int> runs = [];
        void Ran(string writer) => runs[writer] = runs.GetValueOrDefault(writer) + 1;
        var key = Convert.ToBase64String(_k);

        // The net: every writer serialises through TswapJsonContext.Default.Config.
        var text = JsonSerializer.Serialize(new Config([], "", T0.UtcDateTime) with { PendingSlotPrivateKey = key }, TswapJsonContext.Default.Config);
        Assert.False(text.Contains(Member, StringComparison.Ordinal), "the serialiser wrote the plain key member");
        Ran("serialiser");
        var read = JsonSerializer.Deserialize($"{{\"YubiKeySerials\":[],\"RedundancyXor\":\"\",\"Created\":\"2026-11-01T00:00:00Z\",\"{Member}\":\"{key}\"}}",
            TswapJsonContext.Default.Config)!;
        Assert.Null(read.PendingSlotPrivateKey);
        Ran("reader");

        var classicDir = Directory.CreateTempSubdirectory("tswap-legacy-classic-").FullName;
        try
        {
            new Storage(classicDir, time: _clock).SaveConfig(new Config([], "", T0.UtcDateTime) with { PendingSlotPrivateKey = key });
            Assert.False(HasMember(Path.Combine(classicDir, "config.json")));
            Ran("Storage.SaveConfig");
        }
        finally
        {
            Directory.Delete(classicDir, true);
        }

        // A record-store machine whose config.json has the member: a record write, FillVaultId, RecordVaultStore.SaveConfig,
        // vault move.
        using var records = new FleetMachine("legacy-records", SimulatedYubiKeyService.WithKeys(SerialA)) { Time = _clock };
        records.Ok("", "init", "--yubikey");
        void AddMember(bool dropVaultId = false)
        {
            var node = JsonNode.Parse(records.ConfigText)!.AsObject();
            node[Member] = key;
            if (dropVaultId)
                node.Remove("VaultId");
            File.WriteAllText(records.ConfigPath, node.ToJsonString());
        }
        AddMember();
        records.Ok("", "create", "db-pw");
        Assert.False(HasMember(records.ConfigPath));
        Ran("record write (create)");

        AddMember(dropVaultId: true);
        records.Ok("", "names");
        Assert.False(HasMember(records.ConfigPath));
        Assert.NotNull(records.Config.VaultId);
        Ran("FillVaultId");

        AddMember();
        var store = new RecordVaultStore(records.Dir, time: _clock);
        store.SaveConfig(store.LoadConfig());
        Assert.False(HasMember(records.ConfigPath));
        Ran("RecordVaultStore.SaveConfig");

        AddMember();
        records.Ok("", "slots", "--ack");
        Assert.False(HasMember(records.ConfigPath));
        Ran("slots --ack");

        AddMember();
        records.Ok("", "vault", "move", F("moved"), "--yes");
        Assert.False(HasMember(records.ConfigPath));
        Ran("vault move");

        // migrate --to-records: a non-pending classic config with the member (it refuses pending ones).
        using var classic = new FleetMachine("legacy-classic") { Tpm = RandomNumberGenerator.GetBytes(32), Time = _clock };
        ClassicVaultTestSupport.CreateKeyringVault(classic, "--tpm");
        var classicNode = JsonNode.Parse(classic.ConfigText)!.AsObject();
        classicNode[Member] = key;
        File.WriteAllText(classic.ConfigPath, classicNode.ToJsonString());
        classic.Ok("", "migrate", "--to-records");
        Assert.False(HasMember(classic.ConfigPath));
        Ran("migrate --to-records");

        // init --vault-dir over a config with the member.
        using var joining = new FleetMachine("legacy-join", SimulatedYubiKeyService.WithKeys(SerialA)) { Time = _clock };
        PlantCopy(joining, "config.json");
        joining.Ok("yes\n", "init", "--vault-dir", records.VaultDir!);
        Assert.False(HasMember(joining.ConfigPath));
        Ran("init --vault-dir");

        string[] writers = ["serialiser", "reader", "Storage.SaveConfig", "record write (create)", "FillVaultId",
            "RecordVaultStore.SaveConfig", "slots --ack", "vault move", "migrate --to-records", "init --vault-dir"];
        Assert.All(writers, w => Assert.True(runs.GetValueOrDefault(w) >= 1, $"{w} never ran"));
    }

    // ------------------------------------------------------------------ P3i: Strip

    private static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);

    [Fact]
    public void P3i_Strip()
    {
        var legacy = LegacyJson();
        var path = "/config.json";

        var stripped = LegacyPendingKey.Strip(Utf8(legacy), path)!;
        Assert.False(Encoding.UTF8.GetString(stripped).Contains(Member, StringComparison.Ordinal), "the legacy config kept the member");
        Assert.Equal(1, JsonNode.Parse(stripped)!["FutureField"]!.GetValue<int>());

        Assert.Null(LegacyPendingKey.Strip(Utf8("""{"YubiKeySerials":[],"FutureField":1}"""), path));

        var withBom = LegacyPendingKey.Strip([0xEF, 0xBB, 0xBF, .. Utf8(legacy)], path)!;
        Assert.NotEqual(0xEF, withBom[0]);
        Assert.False(Encoding.UTF8.GetString(withBom).Contains(Member, StringComparison.Ordinal), "the BOM config kept the member");

        var twice = LegacyPendingKey.Strip(Utf8($"{{\"{Member}\":\"a\",\"x\":1,\"{Member}\":\"b\"}}"), path)!;
        Assert.False(Encoding.UTF8.GetString(twice).Contains(Member, StringComparison.Ordinal), "a duplicate member was kept");
        Assert.Equal(1, JsonNode.Parse(twice)!["x"]!.GetValue<int>());

        var escaped = LegacyPendingKey.Strip(Utf8("{\"\\u0050endingSlotPrivateKey\":\"a\",\"x\":1}"), path)!;
        Assert.False(Encoding.UTF8.GetString(escaped).Contains("endingSlotPrivateKey", StringComparison.Ordinal), "the escaped member was kept");

        var uncheckable = Assert.Throws<LegacyKeyUncheckableException>(() => LegacyPendingKey.Strip(Utf8($"not json, {Member} here"), path));
        Assert.Equal(LegacyPendingKey.UnparseableConfigWithKeyText(path), uncheckable.Message);

        Assert.Null(LegacyPendingKey.Strip(Utf8("not json at all"), path));

        Assert.Throws<LegacyKeyUncheckableException>(() => LegacyPendingKey.Strip(Utf8($"[\"{Member}\"]"), path));
    }

    // ------------------------------------------------------------------ P3j-P3s: the sweep, through 'slots'

    /// <summary>A finished (non-pending) vault on the joiner, so 'slots' runs normally after its sweep.</summary>
    private void FinishedVault() => _joiner.Ok("", "init", "--yubikey");

    [Fact]
    public void P3j_TheSweep_StripsEveryLegacyBackup_AndLeavesTheOthers()
    {
        FinishedVault();
        var first = PlantCopy(_joiner, "config.json.bak-20261101T000000000Z", mode: Wide);
        var second = PlantCopy(_joiner, "config.json.bak-20261102T000000000Z", mode: Wide);
        var clean = PlantCopy(_joiner, "config.json.bak-20261103T000000000Z", """{"YubiKeySerials":[],"FutureField":2}""", Wide);
        var cleanBytes = File.ReadAllBytes(clean);
        var expected = Without(JsonNode.Parse(LegacyJson())!.AsObject(), Member);

        var (exit, _, err) = _joiner.Run("", "slots");

        Assert.True(exit == 0, err);
        Assert.Contains(Notice(first, second), err);
        foreach (var path in new[] { first, second })
        {
            AssertNoKey(path);
            AssertSameObject(expected, path);
            if (!OperatingSystem.IsWindows())
                Assert.Equal(OwnerOnly, File.GetUnixFileMode(path));
        }
        Assert.True(File.ReadAllBytes(clean).AsSpan().SequenceEqual(cleanBytes), "the clean backup changed");
        if (!OperatingSystem.IsWindows())
            Assert.Equal(Wide, File.GetUnixFileMode(clean));
    }

    [Fact]
    public void P3k_ACopyThatCantBeCleaned_IsANote_AndTheOthersAreStripped()
    {
        FinishedVault();
        var stuck = PlantCopy(_joiner, "config.json.bak-20261101T000000000Z");
        var other = PlantCopy(_joiner, "config.json.bak-20261102T000000000Z");
        var notJson = PlantCopy(_joiner, "config.json.bak-20261103T000000000Z", $"half a file, {Member}: \"AAAA\"");
        _joiner.AcceptSeams = new AcceptFileSeams
        {
            Sweep = new LegacyKeySweepSeams { BeforeWrite = p => { if (p == Path.GetFullPath(stuck)) throw new IOException("disk full"); } },
        };

        var (exit, _, err) = _joiner.Run("", "slots");

        Assert.True(exit == 0, err);
        Assert.Contains(Sweep.LegacyCopyNotCleanedNote(Path.GetFullPath(stuck), "disk full"), err);
        Assert.Contains(Sweep.LegacyCopyNotCleanedNote(Path.GetFullPath(notJson), "it isn't valid JSON but mentions PendingSlotPrivateKey"), err);
        Assert.True(HasMember(stuck));
        AssertNoKey(other);
    }

    [Fact]
    public void P3n_ATempOrphanAndALargeCopy()
    {
        FinishedVault();
        var tmp = PlantCopy(_joiner, "config.json.0123456789AB.tmp");
        var large = _joiner.PathOf("config.json.bak-20261101T000000000Z");
        File.WriteAllText(large, LegacyJson() + new string(' ', 2 * 1024 * 1024));
        var largeBytes = File.ReadAllBytes(large);

        var (exit, _, err) = _joiner.Run("", "slots");

        Assert.True(exit == 0, err);
        AssertNoKey(tmp);
        Assert.Contains(Sweep.LegacyCopyNotCleanedNote(Path.GetFullPath(large), "it is larger than 1 MiB"), err);
        Assert.True(File.ReadAllBytes(large).AsSpan().SequenceEqual(largeBytes), "the large copy was touched");
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int mkfifo(string path, uint mode);

    [SymlinkFact]
    public void P3n_ALinkedCopy_IsANote_AndNeverFollowed()
    {
        FinishedVault();
        var target = F("elsewhere.json");
        File.WriteAllText(target, LegacyJson());
        var targetBytes = File.ReadAllBytes(target);
        var link = _joiner.PathOf("config.json.bak-20261101T000000000Z");
        File.CreateSymbolicLink(link, target);

        var (exit, _, err) = _joiner.Run("", "slots");

        Assert.True(exit == 0, err);
        Assert.Contains(Sweep.LegacyCopyNotCleanedNote(Path.GetFullPath(link), "it is a link"), err);
        Assert.True(File.ReadAllBytes(target).AsSpan().SequenceEqual(targetBytes), "the link's target changed");
        Assert.NotNull(new FileInfo(link).LinkTarget);
    }

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void P3n_AFifoCopy_IsANote_AndNeverRead()
    {
        FinishedVault();
        var fifo = _joiner.PathOf("config.json.bak-20261102T000000000Z");
        Assert.Equal(0, mkfifo(fifo, 0x180));

        var run = Task.Run(() => _joiner.Run("", "slots"));
        Assert.True(run.Wait(TimeSpan.FromSeconds(60)), "slots hung on the FIFO");
        var (exit, _, err) = run.Result;

        Assert.True(exit == 0, err);
        Assert.Contains(Sweep.LegacyCopyNotCleanedNote(Path.GetFullPath(fifo), "it is not a regular file"), err);
    }

    [Fact]
    public void P3o_TheLiveConfigChangedDuringTheSweep_Refuses_AndKeepsTheNewVersion()
    {
        _joiner.Run("", "slot", "request", RequestPath);
        Approve();
        MakeLegacyPendingFromCurrent();
        var backup = PlantCopy(_joiner, "config.json.bak-20261101T000000000Z");
        var backupBytes = File.ReadAllBytes(backup);
        var other = LegacyJson().Replace("FutureField", "OtherField");
        _joiner.AcceptSeams = new AcceptFileSeams
        {
            Sweep = new LegacyKeySweepSeams { AfterRead = p => { if (p == Path.GetFullPath(_joiner.ConfigPath)) File.WriteAllText(p, other); } },
        };

        var (exit, _, err) = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.NotEqual(0, exit);
        Assert.Contains(Sweep.LegacyKeyChangedText(Path.GetFullPath(_joiner.ConfigPath)), err);
        Assert.DoesNotContain(SlotCommand.LegacyPendingText("tswap"), err);
        Assert.True(other == File.ReadAllText(_joiner.ConfigPath), "config.json isn't the version the other process wrote");
        Assert.True(File.ReadAllBytes(backup).AsSpan().SequenceEqual(backupBytes), "a backup was touched");
    }

    [Fact]
    public void P3o_ABackupChangedDuringTheSweep_IsANote()
    {
        FinishedVault();
        var backup = PlantCopy(_joiner, "config.json.bak-20261101T000000000Z");
        _joiner.AcceptSeams = new AcceptFileSeams
        {
            Sweep = new LegacyKeySweepSeams { AfterRead = p => { if (p == Path.GetFullPath(backup)) File.WriteAllText(p, LegacyJson() + " "); } },
        };

        var (exit, _, err) = _joiner.Run("", "slots");

        Assert.True(exit == 0, err);
        Assert.Contains(Sweep.LegacyCopyNotCleanedNote(Path.GetFullPath(backup), "it changed while tswap was checking it"), err);
    }

    [Fact]
    public void P3o_AnotherSweepCleanedTheLiveConfig_TheCommandGoesOn()
    {
        _joiner.Run("", "slot", "request", RequestPath);
        Approve();
        var legacy = MakeLegacyPendingFromCurrent();
        var stripped = Without(legacy, Member).ToJsonString();
        _joiner.AcceptSeams = new AcceptFileSeams
        {
            Sweep = new LegacyKeySweepSeams { AfterRead = p => { if (p == Path.GetFullPath(_joiner.ConfigPath)) File.WriteAllText(p, stripped); } },
        };

        var (exit, _, err) = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.NotEqual(0, exit);
        Assert.DoesNotContain(Sweep.LegacyKeyChangedText(Path.GetFullPath(_joiner.ConfigPath)), err);
        Assert.DoesNotContain("Removed an unprotected slot private key", err);
        Assert.Contains(SlotCommand.LegacyPendingText("tswap"), err);
    }

    [Fact]
    public void P3p_AnUnreadableLiveConfig_Refuses_AndTouchesNothingElse()
    {
        MakeLegacyPending();
        var backup = PlantCopy(_joiner, "config.json.bak-20261101T000000000Z");
        var config = File.ReadAllBytes(_joiner.ConfigPath);
        _joiner.AcceptSeams = new AcceptFileSeams
        {
            Sweep = new LegacyKeySweepSeams { BeforeRead = p => { if (p == Path.GetFullPath(_joiner.ConfigPath)) throw new UnauthorizedAccessException("permission denied"); } },
        };

        var (exit, _, err) = _joiner.Run("", "slots");

        Assert.NotEqual(0, exit);
        Assert.Contains(Sweep.LegacyKeyUnreadableText(Path.GetFullPath(_joiner.ConfigPath), "permission denied"), err);
        Assert.True(HasMember(backup));
        Assert.True(File.ReadAllBytes(_joiner.ConfigPath).AsSpan().SequenceEqual(config), "config.json changed");
    }

    [Fact]
    public void P3q_AUtf16ConfigWithAByteOrderMark_IsStripped_AndWrittenAsUtf8()
    {
        MakeLegacyPending();
        File.WriteAllText(_joiner.ConfigPath, File.ReadAllText(_joiner.ConfigPath), new UnicodeEncoding(bigEndian: false, byteOrderMark: true));

        var (_, _, err) = _joiner.Run("", "slots");

        Assert.Contains(Notice(_joiner.ConfigPath), err);
        var bytes = File.ReadAllBytes(_joiner.ConfigPath);
        Assert.NotEqual(0xFF, bytes[0]);
        Assert.Equal((byte)'{', bytes[0]);
        Assert.False(Encoding.UTF8.GetString(bytes).Contains(Member, StringComparison.Ordinal), "config.json kept the member");
        AssertNoKey(_joiner.ConfigPath);
    }

    [Theory]
    [InlineData("utf-16le")]
    [InlineData("utf-32le")]
    public void P3q_AConfigWithoutAByteOrderMark_InAWideEncoding_IsUncheckable(string encoding)
    {
        MakeLegacyPending();
        Encoding wide = encoding == "utf-16le" ? new UnicodeEncoding(false, false) : new UTF32Encoding(false, false);
        File.WriteAllBytes(_joiner.ConfigPath, wide.GetBytes(File.ReadAllText(_joiner.ConfigPath)));
        var bytes = File.ReadAllBytes(_joiner.ConfigPath);

        var (exit, _, err) = _joiner.Run("", "slots");

        Assert.NotEqual(0, exit);
        Assert.Contains(LegacyPendingKey.UnparseableConfigWithKeyText(Path.GetFullPath(_joiner.ConfigPath)), err);
        Assert.True(File.ReadAllBytes(_joiner.ConfigPath).AsSpan().SequenceEqual(bytes), "config.json changed");
    }

    [SymlinkFact]
    public void P3r_ALinkedLiveConfig_IsCheckedOnly()
    {
        var target = F("real-config.json");
        File.WriteAllText(target, LegacyJson());
        var targetBytes = File.ReadAllBytes(target);
        File.CreateSymbolicLink(_joiner.ConfigPath, target);

        var (exit, _, err) = _joiner.Run("", "slots");

        Assert.NotEqual(0, exit);
        Assert.Contains(Sweep.LegacyKeyLinkedConfigText(Path.GetFullPath(_joiner.ConfigPath), Path.GetFullPath(target)), err);
        Assert.DoesNotContain("Removed an unprotected slot private key", err);
        Assert.NotNull(new FileInfo(_joiner.ConfigPath).LinkTarget);
        Assert.True(File.ReadAllBytes(target).AsSpan().SequenceEqual(targetBytes), "the link's target changed");
    }

    // GLM r1 F1: a dangling link at config.json holds no key; the sweep leaves it to the command (whose error is the one it gave before T74), and never
    // claims it couldn't read a 0.3.3 key from it.
    [SymlinkFact]
    public void P3r_ADanglingLiveConfigLink_IsNotASweepRefusal()
    {
        File.CreateSymbolicLink(_joiner.ConfigPath, F("missing-config.json"));

        var (_, _, err) = _joiner.Run("", "slots");

        Assert.DoesNotContain("to check it for an unprotected slot private key", err);
        Assert.Contains("Could not find file", err); // the store's own error for it, as before T74
    }

    [SymlinkFact]
    public void P3r_ALinkedLiveConfigWithoutTheKey_IsLeftAlone()
    {
        FinishedVault();
        var target = F("real-config.json");
        File.Move(_joiner.ConfigPath, target);
        File.CreateSymbolicLink(_joiner.ConfigPath, target);
        var targetBytes = File.ReadAllBytes(target);

        var (exit, _, err) = _joiner.Run("", "slots");

        Assert.True(exit == 0, err);
        Assert.NotNull(new FileInfo(_joiner.ConfigPath).LinkTarget);
        Assert.True(File.ReadAllBytes(target).AsSpan().SequenceEqual(targetBytes), "the link's target changed");
    }

    [Fact]
    public void P3s_EveryNameStartingWithConfig_IsSwept_AndNothingElse()
    {
        FinishedVault();
        string[] copies = ["config.json.bak", "config.json~", "config.json.orig", "config.sync-conflict-20261205-120000-ABCDEFG.json",
            "config (conflicted copy 2026-12-05).json"];
        var paths = copies.Select(name => PlantCopy(_joiner, name)).ToArray();
        var otherJson = PlantCopy(_joiner, "other.json");
        Directory.CreateDirectory(_joiner.PathOf("config.d"));
        var nested = PlantCopy(_joiner, Path.Combine("config.d", "config.json"));

        var (exit, _, err) = _joiner.Run("", "slots");

        Assert.True(exit == 0, err);
        Assert.All(paths, AssertNoKey);
        Assert.True(HasMember(otherJson));
        Assert.True(HasMember(nested));
        Assert.DoesNotContain("config.d", err);
    }

    [Fact]
    public void P3s_ACopyInAnotherCase_IsSwept()
    {
        FinishedVault();
        var upper = PlantCopy(_joiner, "Config.JSON.bak");

        var (exit, _, err) = _joiner.Run("", "slots");

        Assert.True(exit == 0, err);
        AssertNoKey(upper);
    }

    [UnixFact]
    public void P3s_OnACaseSensitiveFileSystem_ConfigJsonInCapitals_IsACopy()
    {
        FinishedVault();
        File.WriteAllText(_joiner.PathOf("CASE-probe"), "");
        if (File.Exists(_joiner.PathOf("case-probe")))
            return; // a case-insensitive volume (macOS default): Config.json would be the live file itself
        var capital = PlantCopy(_joiner, "Config.json");

        var (exit, _, err) = _joiner.Run("", "slots");

        Assert.True(exit == 0, err);
        AssertNoKey(capital);
        Assert.Null(_joiner.Config.PendingSlotId);
    }

    // ------------------------------------------------------------------ P3l, P3t: the stores' backups

    public static TheoryData<string> Stores => ["Storage", "RecordVaultStore"];

    private IFileVaultStore Store(string kind, string dir) =>
        kind == "Storage" ? new Storage(dir, time: _clock) : new RecordVaultStore(dir, time: _clock);

    [Theory]
    [MemberData(nameof(Stores))]
    public void P3l_BackupConfig_LeavesOutThePlainKey(string kind)
    {
        var dir = Directory.CreateTempSubdirectory("tswap-legacy-backup-").FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, "config.json"), LegacyJson());

            var backup = Store(kind, dir).BackupConfig();

            Assert.Equal(Path.Combine(dir, "config.json") + ".bak-20261204T100000000Z", backup);
            AssertNoKey(backup);
            AssertSameObject(Without(JsonNode.Parse(LegacyJson())!.AsObject(), Member), backup);
            if (!OperatingSystem.IsWindows())
                Assert.Equal(OwnerOnly, File.GetUnixFileMode(backup));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Theory]
    [MemberData(nameof(Stores))]
    public void P3t_BackupConfig_OfAnUnparseableConfigMentioningTheKey_Refuses(string kind)
    {
        var dir = Directory.CreateTempSubdirectory("tswap-legacy-backup-").FullName;
        try
        {
            var config = Path.Combine(dir, "config.json");
            File.WriteAllText(config, $"half a file, {Member}: \"AAAA\"");

            var ex = Assert.Throws<LegacyKeyUncheckableException>(() => Store(kind, dir).BackupConfig());

            Assert.Equal(LegacyPendingKey.UnparseableConfigWithKeyText(config), ex.Message);
            Assert.Empty(Directory.GetFiles(dir, "config.json.bak-*"));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    // ------------------------------------------------------------------ P3u: every sweep call site

    [Fact]
    public void P3u_EverySweepCallSite_StripsALegacyBackup()
    {
        Dictionary<string, int> runs = [];
        const string BackupName = "config.json.bak-20261101T000000000Z";

        void Site(string name, FleetMachine m, Func<(int Exit, string Out, string Err)> run)
        {
            var backup = PlantCopy(m, BackupName);
            var (_, _, err) = run();
            Assert.False(HasMember(backup), $"{name}: the backup still holds the key");
            Assert.Contains(Notice(backup), err);
            File.Delete(backup);
            runs[name] = runs.GetValueOrDefault(name) + 1;
        }

        using var host = new FleetMachine("legacy-host", SimulatedYubiKeyService.WithKeys(SerialA, 33333333)) { Tpm = RandomNumberGenerator.GetBytes(32), Time = _clock };
        host.Ok("", "init", "--tpm", "--no-password", "--no-recovery");
        using var requester = new FleetMachine("legacy-requester", SimulatedYubiKeyService.WithKeys(SerialB)) { Time = _clock };
        using var tpmRequester = new FleetMachine("legacy-tpm-requester") { Tpm = RandomNumberGenerator.GetBytes(32), Time = _clock };
        var request = F("u-request.json");
        var approve = F("u-approve.json");

        Site("slot request", requester, () => requester.Run("", "slot", "request", request));
        Site("slot request --tpm", tpmRequester, () => tpmRequester.Run("", "slot", "request", "--tpm", F("u-tpm-request.json")));
        Site("slot approve", host, () => host.Run("", "slot", "approve", request, approve));
        Site("slot accept", requester, () => requester.Run("", "slot", "accept", approve));
        Site("slot merge", host, () => host.Run("", "slot", "merge", approve + ".receipt.json"));
        host.Keys.PluggedIn = [33333333];
        Site("slot add --yubikey", host, () => host.Run("", "slot", "add", "--yubikey"));
        host.Keys.PluggedIn = [SerialA, 33333333];
        Site("slots", requester, () => requester.Run("", "slots"));

        using var enrolling = new FleetMachine("legacy-enrolment", SimulatedYubiKeyService.WithKeys(44444444)) { Time = _clock };
        var ssh = new LoopbackSshTransport(host, "sudo", "-n", "tswap");
        enrolling.Ssh = ssh;
        ssh.Override = rest => rest is ["slot", "approve", ..] ? new TswapCli.Ssh.SshResult(1, []) : null;
        Assert.NotEqual(0, enrolling.Run("", "slot", "enrol", "--via", "admin@host", "--batch").Exit);
        ssh.Override = null;
        Site("slot enrol", enrolling, () => enrolling.Run("", "slot", "enrol", "--via", "admin@host", "--batch"));

        using var fresh = new FleetMachine("legacy-fresh", SimulatedYubiKeyService.WithKeys(55555555)) { Time = _clock };
        Site("init --yubikey", fresh, () => fresh.Run("", "init", "--yubikey"));
        using var joining = new FleetMachine("legacy-joining", SimulatedYubiKeyService.WithKeys(SerialA)) { Time = _clock };
        Site("init --vault-dir", joining, () => joining.Run("", "init", "--vault-dir", host.VaultDir!));

        // Not a sweeping command: 'slot stage' runs as the SSH user on the host's staging folder.
        var staged = PlantCopy(host, BackupName);
        var stagedBytes = File.ReadAllBytes(staged);
        host.Run(File.ReadAllText(request), "slot", "stage", "aaaa1111", "put", "request");
        Assert.True(File.ReadAllBytes(staged).AsSpan().SequenceEqual(stagedBytes), "slot stage touched the host's backup");

        string[] sites = ["slot request", "slot request --tpm", "slot approve", "slot accept", "slot merge", "slot add --yubikey",
            "slot enrol", "slots", "init --yubikey", "init --vault-dir"];
        Assert.All(sites, s => Assert.True(runs.GetValueOrDefault(s) >= 1, $"{s} never ran"));
    }
}
