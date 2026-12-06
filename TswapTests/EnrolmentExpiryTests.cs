using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using Xunit;

namespace TswapTests;

/// <summary>
/// A clock a test sets by hand (brief T74: tests never use the real clock). With <see cref="Step"/> set, every reading
/// moves it on by that much afterwards, so a test can see how many readings a command took.
/// </summary>
internal sealed class SettableClock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;

    public TimeSpan Step { get; set; }

    public override DateTimeOffset GetUtcNow()
    {
        var reading = Now;
        Now += Step;
        return reading;
    }
}

/// <summary>
/// Brief T74 task 1, table C: request and approve files expire (#499), checked through the CLI with fixed clocks.
/// <c>R</c> is the requesting machine's clock, <c>A</c> the approver's; <c>T0</c> is 2026-12-04T10:00:00Z. Every refusal
/// also checks that nothing was written (<see cref="Snapshot"/>).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public class EnrolmentExpiryTests : IDisposable
{
    private const int SerialB = RecordVaultTestSupport.SerialB;
    private static readonly DateTimeOffset T0 = Instant("2026-12-04T10:00:00Z");
    private static readonly TimeSpan Ms = TimeSpan.FromMilliseconds(1);
    private static readonly TimeSpan Week = TimeSpan.FromDays(7);
    private static readonly TimeSpan Skew = TimeSpan.FromMinutes(10);

    private readonly SettableClock _r = new(T0);
    private readonly SettableClock _a = new(T0);
    private readonly FleetMachine _approver;
    private readonly FleetMachine _joiner;
    private readonly string _files = Directory.CreateTempSubdirectory("tswap-expiry-").FullName;

    public EnrolmentExpiryTests()
    {
        _approver = new FleetMachine("expiry-approver") { Tpm = RandomNumberGenerator.GetBytes(32), Time = _a };
        _approver.Ok("", "init", "--tpm", "--no-password", "--no-recovery");
        _joiner = new FleetMachine("expiry-joiner", SimulatedYubiKeyService.WithKeys(SerialB)) { Time = _r };
    }

    public void Dispose()
    {
        _approver.Dispose();
        _joiner.Dispose();
        Directory.Delete(_files, true);
    }

    private static DateTimeOffset Instant(string iso) => DateTimeOffset.Parse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);

    private string RequestPath => Path.Combine(_files, "request.json");
    private string ApprovePath => Path.Combine(_files, "approve.json");

    private (int Exit, string Out, string Err) Request(params string[] flags) =>
        _joiner.Run("", ["slot", "request", .. flags, RequestPath]);

    private (int Exit, string Out, string Err) Approve() => _approver.Run("", "slot", "approve", RequestPath, ApprovePath);

    private (int Exit, string Out, string Err) Accept() => _joiner.Run("", "slot", "accept", ApprovePath);

    private void RequestAt(DateTimeOffset r)
    {
        _r.Now = r;
        var (exit, _, err) = Request();
        Assert.True(exit == 0, err);
    }

    private void ApproveAt(DateTimeOffset a)
    {
        _a.Now = a;
        var (exit, _, err) = Approve();
        Assert.True(exit == 0, err);
    }

    private (int Exit, string Out, string Err) AcceptAt(DateTimeOffset r)
    {
        _r.Now = r;
        return Accept();
    }

    private void AssertJoined((int Exit, string Out, string Err) accept)
    {
        Assert.True(accept.Exit == 0, accept.Err);
        Assert.Null(_joiner.Config.PendingSlotId);
        Assert.NotNull(_joiner.Config.KeyringSlotId);
    }

    private SlotRequestFile RequestFile => SlotEnrolmentFileCodec.DeserializeRequest(File.ReadAllText(RequestPath));
    private SlotApproveFile ApproveFile => SlotEnrolmentFileCodec.DeserializeApprove(File.ReadAllText(ApprovePath));
    private EnrolmentTimes PendingTimes => new(_joiner.Config.PendingRequestCreatedAt!.Value, _joiner.Config.PendingRequestValidForSeconds!.Value);

    /// <summary>What a refusal must leave as it was: both configs, the approve file, and no vault folder on the joiner.</summary>
    private sealed record Snapshot(string? JoinerConfig, string ApproverConfig, byte[]? Approve, bool JoinerVault);

    private Snapshot Take() => new(
        File.Exists(_joiner.ConfigPath) ? _joiner.ConfigText : null,
        _approver.ConfigText,
        File.Exists(ApprovePath) ? File.ReadAllBytes(ApprovePath) : null,
        Directory.Exists(Path.Combine(_joiner.Dir, "vault")));

    private void AssertUnchanged(Snapshot before)
    {
        var after = Take();
        Assert.Equal(before.JoinerConfig, after.JoinerConfig);
        Assert.Equal(before.ApproverConfig, after.ApproverConfig);
        Assert.True((before.Approve is null && after.Approve is null)
                    || (before.Approve is not null && after.Approve is not null && before.Approve.AsSpan().SequenceEqual(after.Approve)),
            "the approve file changed");
        Assert.Equal(before.JoinerVault, after.JoinerVault);
    }

    private void AssertRefused((int Exit, string Out, string Err) run, string text, Snapshot before)
    {
        Assert.NotEqual(0, run.Exit);
        Assert.Contains(text, run.Err);
        AssertUnchanged(before);
    }

    private static void EditJson(string path, Action<JsonObject> edit)
    {
        var node = JsonNode.Parse(File.ReadAllText(path))!.AsObject();
        edit(node);
        File.WriteAllText(path, node.ToJsonString());
    }

    // ------------------------------------------------------------------ C1-C4: the request at approve

    [Fact]
    public void C1_OneClockReadingPerRequest_TheFilesCarryTheirMakersInstants()
    {
        _r.Step = TimeSpan.FromSeconds(1);
        RequestAt(T0);
        _r.Step = TimeSpan.Zero;

        Assert.Equal(RequestFile.CreatedAt, _joiner.Config.PendingRequestCreatedAt);
        Assert.Equal(RequestFile.ValidForSeconds, _joiner.Config.PendingRequestValidForSeconds);
        Assert.Equal(EnrolmentValidity.DefaultValidForSeconds, RequestFile.ValidForSeconds);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(RequestFile.CreatedAt!.Value).UtcDateTime, _joiner.Config.Created);

        ApproveAt(T0 + Week - Ms);
        Assert.Equal((T0 + Week - Ms).ToUnixTimeSeconds(), ApproveFile.CreatedAt);
        Assert.Equal(EnrolmentValidity.DefaultValidForSeconds, ApproveFile.ValidForSeconds);

        AssertJoined(AcceptAt(T0 + Week - Ms));
    }

    [Fact]
    public void C2_ApproveAtTheExpiry_IsRefused_WithoutAnUnlock()
    {
        RequestAt(T0);
        var times = RequestFile.Times;
        _a.Now = T0 + Week;
        var before = Take();
        List<string> calls = [];

        (int, string, string) run;
        using (SimulatedHardwareService.ObserveCalls((backend, call) => calls.Add($"{backend}:{call}")))
            run = Approve();

        AssertRefused(run, SlotCommand.RequestExpiredText(times, "tswap"), before);
        Assert.False(File.Exists(ApprovePath));
        Assert.Empty(calls);
    }

    [Fact]
    public void C3_AnApproverTenMinutesBehind_Approves()
    {
        RequestAt(T0);

        ApproveAt(T0 - Skew);

        Assert.True(File.Exists(ApprovePath));
    }

    [Fact]
    public void C4_AnApproverMoreThanTenMinutesBehind_IsRefused()
    {
        RequestAt(T0);
        var times = RequestFile.Times;
        var now = T0 - Skew - Ms;
        _a.Now = now;
        var before = Take();

        AssertRefused(Approve(), SlotCommand.RequestFromTheFutureText(times, now, "tswap"), before);
        Assert.False(File.Exists(ApprovePath));
    }

    // ------------------------------------------------------------------ C5-C12, C17-C20: accept

    [Fact]
    public void C5_AcceptAtThePendingExpiry_IsRefused()
    {
        RequestAt(T0);
        ApproveAt(T0 + TimeSpan.FromHours(1));
        _r.Now = T0 + Week;
        var before = Take();

        AssertRefused(Accept(), SlotCommand.PendingExpiredText(PendingTimes, "tswap"), before);
    }

    [Fact]
    public void C6_AnApproverTenMinutesAhead_Joins()
    {
        RequestAt(T0);
        ApproveAt(T0 + TimeSpan.FromMinutes(70));

        AssertJoined(AcceptAt(T0 + TimeSpan.FromHours(1)));
    }

    // C6's approve file one step further ahead than the skew. Files carry whole seconds, so the step is taken on the
    // accepting clock (accept 1 ms earlier) rather than the approving one (which the file rounds down).
    [Fact]
    public void C7_AnApproveFileMoreThanTenMinutesAhead_IsRefused()
    {
        RequestAt(T0);
        ApproveAt(T0 + TimeSpan.FromMinutes(70));
        var now = T0 + TimeSpan.FromHours(1) - Ms;
        _r.Now = now;
        var before = Take();

        AssertRefused(Accept(), SlotCommand.ApproveFromTheFutureText(ApproveFile.Times, now), before);
    }

    [Fact]
    public void C8_AWindowAcrossTheLeapDay_Joins()
    {
        RequestAt(Instant("2028-02-29T23:59:59Z"));
        ApproveAt(Instant("2028-03-01T00:00:00Z"));

        AssertJoined(AcceptAt(Instant("2028-03-07T23:59:58.999Z")));
    }

    [Fact]
    public void C9_AWindowAcrossTheLeapDay_ExpiresSevenDaysLater()
    {
        RequestAt(Instant("2028-02-29T23:59:59Z"));
        ApproveAt(Instant("2028-03-01T00:00:00Z"));
        _r.Now = Instant("2028-03-07T23:59:59Z");
        var before = Take();

        AssertRefused(Accept(), SlotCommand.PendingExpiredText(PendingTimes, "tswap"), before);
    }

    [Theory]
    [InlineData("ValidForSeconds", 2_592_000L)]
    [InlineData("CreatedAt", 1L)]
    public void C10_C11_AnEditedApproveTime_FailsTheUnwrap(string member, long change)
    {
        RequestAt(T0);
        ApproveAt(T0);
        EditJson(ApprovePath, o => o[member] = member == "CreatedAt" ? o[member]!.GetValue<long>() + change : change);
        _r.Now = T0 + TimeSpan.FromHours(1);
        var before = Take();

        AssertRefused(Accept(), SlotPayloadWrap.AuthenticationFailedMessage, before);
    }

    [Fact]
    public void C12_AnEditedRequestTime_DoesNotStretchThePendingWindow()
    {
        RequestAt(T0);
        EditJson(RequestPath, o => o["CreatedAt"] = (T0 + TimeSpan.FromHours(1)).ToUnixTimeSeconds());
        ApproveAt(T0 + TimeSpan.FromHours(2));
        _r.Now = T0 + Week;
        var before = Take();

        AssertRefused(Accept(), SlotCommand.PendingExpiredText(PendingTimes, "tswap"), before);
    }

    [Fact]
    public void C17_AnApproverTenMinutesBehind_JoinsUntilItsFileExpires()
    {
        RequestAt(T0);
        ApproveAt(T0 - Skew);

        AssertJoined(AcceptAt(T0 + Week - Skew - Ms));
    }

    [Fact]
    public void C18_AnApproveFileExpiringBeforeThePendingRequest_IsRefused()
    {
        RequestAt(T0);
        ApproveAt(T0 - Skew);
        _r.Now = T0 + Week - Skew;
        var before = Take();

        AssertRefused(Accept(), SlotCommand.ApproveExpiredText(ApproveFile.Times, "tswap"), before);
    }

    [Fact]
    public void C19_TheRequestingClockSetBackTenMinutes_Joins()
    {
        RequestAt(T0);
        ApproveAt(T0);

        AssertJoined(AcceptAt(T0 - Skew));
    }

    [Fact]
    public void C20_TheRequestingClockSetBackFurther_IsRefused()
    {
        RequestAt(T0);
        ApproveAt(T0);
        var now = T0 - Skew - Ms;
        _r.Now = now;
        var before = Take();

        AssertRefused(Accept(), SlotCommand.PendingFromTheFutureText(PendingTimes, now, "tswap"), before);
    }

    // ------------------------------------------------------------------ C13, C14: version 2 files

    [Fact]
    public void C13_AVersion2Request_IsRefused_WithoutAnUnlock()
    {
        RequestAt(T0);
        EditJson(RequestPath, o => { o["FormatVersion"] = 2; o.Remove("CreatedAt"); o.Remove("ValidForSeconds"); });
        var before = Take();
        List<string> calls = [];

        (int, string, string) run;
        using (SimulatedHardwareService.ObserveCalls((backend, call) => calls.Add($"{backend}:{call}")))
            run = Approve();

        AssertRefused(run, SlotEnrolmentFileCodec.LegacyRequestFileText, before);
        Assert.Empty(calls);
    }

    [Fact]
    public void C14_AVersion2ApproveFile_IsRefused()
    {
        RequestAt(T0);
        ApproveAt(T0);
        EditJson(ApprovePath, o => { o["FormatVersion"] = 2; o.Remove("CreatedAt"); o.Remove("ValidForSeconds"); });
        var before = Take();

        AssertRefused(AcceptAt(T0), SlotEnrolmentFileCodec.LegacyApproveFileText, before);
    }

    // ------------------------------------------------------------------ C15, C16, C21: slot enrol and the output lines

    private LoopbackSshTransport EnrolThroughTheApprover()
    {
        var ssh = new LoopbackSshTransport(_approver, "sudo", "-n", "tswap");
        _joiner.Ssh = ssh;
        return ssh;
    }

    private (int Exit, string Out, string Err) Enrol(params string[] flags) =>
        _joiner.Run("", ["slot", "enrol", "--via", "admin@host", "--batch", .. flags]);

    /// <summary>A kept enrolment: the host's approve fails once, at R = T0.</summary>
    private void KeptRequest(LoopbackSshTransport ssh)
    {
        _r.Now = T0;
        ssh.Override = rest => rest is ["slot", "approve", ..] ? new TswapCli.Ssh.SshResult(1, []) : null;
        Assert.NotEqual(0, Enrol().Exit);
        ssh.Override = null;
        ssh.Calls.Clear();
    }

    [Fact]
    public void C15_EnrolContinuingAnExpiredRequest_IsRefusedWithoutAnSshCall()
    {
        var ssh = EnrolThroughTheApprover();
        KeptRequest(ssh);
        _r.Now = T0 + Week;
        var before = Take();

        AssertRefused(Enrol(), SlotCommand.PendingExpiredText(PendingTimes, "tswap"), before);
        Assert.Empty(ssh.Calls);
    }

    [Fact]
    public void C21_EnrolContinuingARequestFromTheFuture_IsRefusedWithoutAnSshCall()
    {
        var ssh = EnrolThroughTheApprover();
        KeptRequest(ssh);
        var now = T0 - Skew - Ms;
        _r.Now = now;
        var before = Take();

        AssertRefused(Enrol(), SlotCommand.PendingFromTheFutureText(PendingTimes, now, "tswap"), before);
        Assert.Empty(ssh.Calls);
    }

    [Fact]
    public void C16_RequestAndApprove_SayWhenTheirFilesExpire()
    {
        _r.Now = T0;
        var (requestExit, requestOut, requestErr) = Request();
        Assert.True(requestExit == 0, requestErr);
        Assert.Contains(SlotCommand.RequestValidUntilLine(RequestFile.Times), requestOut);
        Assert.Contains("It expires at 2026-12-11 10:00:00 UTC", requestOut);

        _a.Now = T0 + TimeSpan.FromHours(3);
        var (approveExit, approveOut, approveErr) = Approve();
        Assert.True(approveExit == 0, approveErr);
        Assert.Contains(SlotCommand.ApproveValidUntilLine(ApproveFile.Times), approveOut);
        Assert.Contains("It expires at 2026-12-11 13:00:00 UTC", approveOut);
    }

    [Fact]
    public void C16_EnrolsRequestStep_SaysWhenTheRequestExpires()
    {
        var ssh = EnrolThroughTheApprover();
        _r.Now = T0;
        _a.Now = T0;

        var (exit, stdout, stderr) = Enrol();

        Assert.True(exit == 0, stderr + stdout);
        Assert.Contains(SlotCommand.RequestValidUntilLine(new EnrolmentTimes(T0.ToUnixTimeSeconds(), EnrolmentValidity.DefaultValidForSeconds)), stdout);
        Assert.NotEmpty(ssh.Calls);
    }

    // ------------------------------------------------------------------ C22: a clock outside the range a file can carry

    public static TheoryData<string, string> OutOfRangeClocks
    {
        get
        {
            TheoryData<string, string> rows = [];
            foreach (var what in new[] { "yubikey", "tpm", "secure-enclave", "approve" })
                foreach (var clock in new[] { "MaxCreatedAt + 1 s", "1970-01-01T00:00:00Z", "1969-12-31T23:59:59Z" })
                    rows.Add(what, clock);
            return rows;
        }
    }

    private static DateTimeOffset ClockFor(string clock) => clock == "MaxCreatedAt + 1 s"
        ? DateTimeOffset.FromUnixTimeSeconds(EnrolmentValidity.MaxCreatedAt + 1)
        : Instant(clock);

    private string[] RequestFlags(string what) => what switch
    {
        "tpm" => ["--tpm"],
        "secure-enclave" => ["--secure-enclave", "--with-touch"],
        _ => [],
    };

    private void GiveTheJoinerItsHardware(string what)
    {
        if (what == "tpm")
            _joiner.Tpm = RandomNumberGenerator.GetBytes(32);
        if (what == "secure-enclave")
            _joiner.SecureEnclave = RandomNumberGenerator.GetBytes(32);
    }

    [Theory]
    [MemberData(nameof(OutOfRangeClocks))]
    public void C22_AClockOutsideTheRange_RefusesBeforeAnyPromptHardwareOrWrite(string what, string clock)
    {
        GiveTheJoinerItsHardware(what);
        var now = ClockFor(clock);
        if (what == "approve")
        {
            RequestAt(T0);
            _a.Now = now;
        }
        else
            _r.Now = now;
        var before = Take();
        var requestBefore = File.Exists(RequestPath) ? File.ReadAllText(RequestPath) : null;
        var challenges = _joiner.Keys.Challenges.Count + _approver.Keys.Challenges.Count;
        List<string> calls = [];

        (int, string, string) run;
        using (SimulatedHardwareService.ObserveCalls((backend, call) => calls.Add($"{backend}:{call}")))
            run = what == "approve" ? Approve() : Request(RequestFlags(what));

        AssertRefused(run, SlotCommand.ClockOutOfRangeText(now), before);
        Assert.Empty(calls);
        Assert.Equal(challenges, _joiner.Keys.Challenges.Count + _approver.Keys.Challenges.Count);
        var console = what == "approve" ? _approver.LastConsole! : _joiner.LastConsole!;
        Assert.Equal(0, console.Reads);
        Assert.Equal(requestBefore, File.Exists(RequestPath) ? File.ReadAllText(RequestPath) : null);
        Assert.False(File.Exists(ApprovePath));
    }

    [Theory]
    [InlineData("yubikey")]
    [InlineData("tpm")]
    [InlineData("secure-enclave")]
    public void C22_AClockAtMaxCreatedAt_StillWritesTheRequest(string what)
    {
        GiveTheJoinerItsHardware(what);
        _r.Now = DateTimeOffset.FromUnixTimeSeconds(EnrolmentValidity.MaxCreatedAt);

        var (exit, _, err) = Request(RequestFlags(what));

        Assert.True(exit == 0, err);
        Assert.Equal(EnrolmentValidity.MaxCreatedAt, RequestFile.CreatedAt);
    }
}
