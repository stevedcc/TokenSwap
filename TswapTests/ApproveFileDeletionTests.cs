using System.Security.Cryptography;
using System.Text.Json.Nodes;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Vault;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T74 task 3 (#499): <c>slot accept</c> deletes the approve file it read and every <c>approve.json</c> kept in
/// <c>&lt;config dir&gt;/enrol/</c> once it has joined (D6 step 16, D8); <c>slot request</c> deletes the kept ones once its
/// new pending config is saved. A refused accept deletes nothing; a delete that fails is a note, never a failed accept.
/// Clocks are fixed at <see cref="T0"/>.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public class ApproveFileDeletionTests : IDisposable
{
    private const int SerialB = RecordVaultTestSupport.SerialB;
    private static readonly DateTimeOffset T0 = new(2026, 12, 4, 10, 0, 0, TimeSpan.Zero);

    private readonly SettableClock _clock = new(T0);
    private readonly FleetMachine _approver;
    private readonly FleetMachine _joiner;
    private readonly string _files = Directory.CreateTempSubdirectory("tswap-approve-del-").FullName;

    public ApproveFileDeletionTests()
    {
        _approver = new FleetMachine("del-approver") { Tpm = RandomNumberGenerator.GetBytes(32), Time = _clock };
        _approver.Ok("", "init", "--tpm", "--no-password", "--no-recovery");
        _joiner = new FleetMachine("del-joiner", SimulatedYubiKeyService.WithKeys(SerialB)) { Time = _clock };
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
    private string EnrolRoot => _joiner.PathOf("enrol");

    private void RequestAndApprove(FleetMachine? approver = null, string requestStdin = "", params string[] requestFlags)
    {
        var (exit, _, err) = _joiner.Run(requestStdin, ["slot", "request", .. requestFlags, RequestPath]);
        Assert.True(exit == 0, err);
        var (approveExit, _, approveErr) = (approver ?? _approver).Run("", "slot", "approve", RequestPath, ApprovePath);
        Assert.True(approveExit == 0, approveErr);
    }

    private (int Exit, string Out, string Err) Accept(params string[] extra) =>
        _joiner.Run("", ["slot", "accept", ApprovePath, .. extra]);

    private string KeptApprove(string id, string? content = null)
    {
        var folder = Path.Combine(EnrolRoot, id);
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, "approve.json");
        File.WriteAllText(path, content ?? "{\"kept\":\"" + id + "\"}");
        return path;
    }

    private static void AssertJoined((int Exit, string Out, string Err) run, FleetMachine m)
    {
        Assert.True(run.Exit == 0, run.Err);
        Assert.Null(m.Config.PendingSlotId);
    }

    // ------------------------------------------------------------------ E1-E3: the file read is deleted

    [Fact]
    public void E1_APlainAccept_DeletesTheApproveFile_GivenByARelativePath()
    {
        RequestAndApprove();
        var relative = Path.GetRelativePath(Directory.GetCurrentDirectory(), ApprovePath);

        var run = _joiner.Run("", "slot", "accept", relative);

        AssertJoined(run, _joiner);
        Assert.False(File.Exists(ApprovePath));
        var line = SlotCommand.ApproveDeletedLine(Path.GetFullPath(ApprovePath));
        Assert.Contains(line, run.Out);
        Assert.True(run.Out.IndexOf(line, StringComparison.Ordinal) < run.Out.IndexOf("✓ Slot accepted", StringComparison.Ordinal),
            "the deleted line comes after the accepted line");
    }

    [Fact]
    public void E2_AcceptIntoASharedFolder_DeletesTheApproveFile()
    {
        RequestAndApprove();

        var run = Accept("--vault-dir", _approver.VaultDir!);

        AssertJoined(run, _joiner);
        Assert.False(File.Exists(ApprovePath));
    }

    [Fact]
    public void E2_AcceptOnARecordStoreMachine_DeletesTheApproveFile()
    {
        _joiner.Ok("", "init", "--vault-dir", _approver.VaultDir!);
        RequestAndApprove(requestStdin: "yes\n");

        var run = Accept();

        AssertJoined(run, _joiner);
        Assert.False(File.Exists(ApprovePath));
    }

    [Fact]
    public void E3_SlotEnrol_LeavesNoApproveFile_InBatchMode()
    {
        _joiner.Ssh = new LoopbackSshTransport(_approver, "sudo", "-n", "tswap");

        var (exit, stdout, stderr) = _joiner.Run("", "slot", "enrol", "--via", "admin@host", "--batch");

        Assert.True(exit == 0, stderr + stdout);
        Assert.Empty(Directory.GetFiles(_joiner.Dir, "approve.json", SearchOption.AllDirectories));
        Assert.Empty(Directory.GetFiles(_approver.Dir, "approve.json", SearchOption.AllDirectories));
    }

    [Fact]
    public void E3_SlotEnrol_LeavesNoApproveFile_Interactively()
    {
        _joiner.Ssh = new LoopbackSshTransport(_approver, "tswap") { InteractivePrefix = ["sudo", "tswap"] };

        var (exit, stdout, stderr) = _joiner.RunOnTerminal("\n\n\n\n", "slot", "enrol", "--via", "admin@host");

        Assert.True(exit == 0, stderr + stdout);
        Assert.Empty(Directory.GetFiles(_joiner.Dir, "approve.json", SearchOption.AllDirectories));
        Assert.False(Directory.Exists(_approver.PathOf("enrol-staged")) &&
                     Directory.GetFiles(_approver.PathOf("enrol-staged"), "approve.json", SearchOption.AllDirectories).Length > 0,
            "the host's staging folder still has an approve.json");
    }

    // ------------------------------------------------------------------ E4-E6, E13: a delete that can't or needn't happen

    [Theory]
    [InlineData("IOException")]
    [InlineData("UnauthorizedAccessException")]
    public void E4_E5_ADeleteThatFails_IsANote_AndTheAcceptStands(string kind)
    {
        RequestAndApprove();
        var full = Path.GetFullPath(ApprovePath);
        _joiner.AcceptSeams = new AcceptFileSeams
        {
            BeforeApproveDelete = p =>
            {
                if (p == full)
                    throw kind == "IOException" ? new IOException("read-only file system") : new UnauthorizedAccessException("read-only file system");
            },
        };

        var run = Accept();

        AssertJoined(run, _joiner);
        Assert.Contains(SlotCommand.ApproveNotDeletedText(full, "read-only file system"), run.Err);
        Assert.True(File.Exists(ApprovePath));
    }

    [SymlinkFact]
    public void E6_AnApproveFileThatIsALink_OnlyTheLinkIsDeleted()
    {
        RequestAndApprove();
        var target = F("elsewhere-approve.json");
        File.Move(ApprovePath, target);
        File.CreateSymbolicLink(ApprovePath, target);
        var targetBytes = File.ReadAllBytes(target);

        var run = Accept();

        AssertJoined(run, _joiner);
        Assert.False(File.Exists(ApprovePath) || new FileInfo(ApprovePath).LinkTarget is not null, "the link is still there");
        Assert.True(File.ReadAllBytes(target).AsSpan().SequenceEqual(targetBytes), "the link's target changed");
        Assert.Contains(SlotCommand.ApproveLinkNote(Path.GetFullPath(ApprovePath), Path.GetFullPath(target)), run.Err);
    }

    [Fact]
    public void E13_AFileAlreadyGone_PrintsNothing()
    {
        RequestAndApprove();
        var full = Path.GetFullPath(ApprovePath);
        _joiner.AcceptSeams = new AcceptFileSeams { BeforeApproveDelete = p => { if (p == full) File.Delete(p); } };

        var run = Accept();

        AssertJoined(run, _joiner);
        Assert.DoesNotContain("Approve file deleted", run.Out);
        Assert.DoesNotContain("Note:", run.Err);
    }

    // ------------------------------------------------------------------ E7: a refused accept deletes nothing

    private void AssertKeptAll(string[] kept, byte[][] keptBytes, byte[] approveBytes)
    {
        Assert.True(File.ReadAllBytes(ApprovePath).AsSpan().SequenceEqual(approveBytes), "the approve file changed or went");
        for (var i = 0; i < kept.Length; i++)
            Assert.True(File.ReadAllBytes(kept[i]).AsSpan().SequenceEqual(keptBytes[i]), $"{kept[i]} changed or went");
    }

    public static TheoryData<string> Refusals => ["wrong slot id", "expired"];

    [Theory]
    [MemberData(nameof(Refusals))]
    public void E7_ARefusedAccept_DeletesNothing(string refusal)
    {
        RequestAndApprove();
        string[] kept = [KeptApprove("aaaa1111"), KeptApprove("bbbb2222")];
        if (refusal == "wrong slot id")
        {
            var node = JsonNode.Parse(File.ReadAllText(ApprovePath))!.AsObject();
            node["NewSlotId"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
            File.WriteAllText(ApprovePath, node.ToJsonString());
        }
        else
            _clock.Now = T0 + TimeSpan.FromDays(7);
        var keptBytes = kept.Select(File.ReadAllBytes).ToArray();
        var approveBytes = File.ReadAllBytes(ApprovePath);

        var (exit, _, _) = Accept();

        Assert.NotEqual(0, exit);
        AssertKeptAll(kept, keptBytes, approveBytes);
    }

    [Fact]
    public void E7_AWrongTpmPassword_DeletesNothing()
    {
        const string Password = "correct horse battery staple";
        using var approver = new FleetMachine("del-pw-approver") { Tpm = RandomNumberGenerator.GetBytes(32), Time = _clock };
        PasswordVaultTestSupport.InitTpmPasswordVault(approver, Password);
        _joiner.Tpm = RandomNumberGenerator.GetBytes(32);
        var (exit0, _, err0) = _joiner.Run(Password + "\n", "slot", "request", "--tpm", "--password", "--vault-dir", approver.VaultDir!, RequestPath);
        Assert.True(exit0 == 0, err0);
        var (exit1, _, err1) = approver.RunOnTerminal(Password + "\n", "slot", "approve", RequestPath, ApprovePath);
        Assert.True(exit1 == 0, err1);
        string[] kept = [KeptApprove("aaaa1111")];
        var keptBytes = kept.Select(File.ReadAllBytes).ToArray();
        var approveBytes = File.ReadAllBytes(ApprovePath);

        var (exit, _, err) = _joiner.Run("not the password\n", "slot", "accept", ApprovePath);

        Assert.NotEqual(0, exit);
        Assert.Contains(SlotCommand.AcceptPendingPasswordText, err);
        AssertKeptAll(kept, keptBytes, approveBytes);
    }

    // The config save fails: the config folder can't be written (Unix modes; no tswap seam sits on SaveConfig).
    [UnixNonRootFact]
    public void E7_AFailedSave_DeletesNothing()
    {
        RequestAndApprove();
        string[] kept = [KeptApprove("aaaa1111")];
        var keptBytes = kept.Select(File.ReadAllBytes).ToArray();
        var approveBytes = File.ReadAllBytes(ApprovePath);
        File.SetUnixFileMode(_joiner.Dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            var (exit, _, _) = Accept();

            Assert.NotEqual(0, exit);
        }
        finally
        {
            File.SetUnixFileMode(_joiner.Dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        AssertKeptAll(kept, keptBytes, approveBytes);
        Assert.NotNull(_joiner.Config.PendingSlotId);
    }

    // ------------------------------------------------------------------ E8, E9: --receipt and the order

    public static TheoryData<string> ReceiptSpellings => ["as given", "another spelling"];

    public static TheoryData<string> ReceiptLinks => ["receipt links to approve", "approve links to receipt"];

    [Theory]
    [MemberData(nameof(ReceiptSpellings))]
    public void E8_AReceiptThatIsTheApproveFile_IsAUsageError(string alias) => AssertReceiptRefused(alias);

    [SymlinkTheory]
    [MemberData(nameof(ReceiptLinks))]
    public void E8_AReceiptLinkedToTheApproveFile_IsAUsageError(string alias) => AssertReceiptRefused(alias);

    private void AssertReceiptRefused(string alias)
    {
        RequestAndApprove();
        string approve = ApprovePath, receipt;
        switch (alias)
        {
            case "as given":
                receipt = ApprovePath;
                break;
            case "another spelling":
                receipt = Path.Combine(_files, ".", "sub", "..", "approve.json");
                break;
            case "receipt links to approve":
                receipt = F("receipt-link.json");
                File.CreateSymbolicLink(receipt, ApprovePath);
                break;
            default:
                var real = F("real-approve.json");
                File.Move(ApprovePath, real);
                File.CreateSymbolicLink(ApprovePath, real);
                receipt = real;
                break;
        }
        var config = _joiner.ConfigText;
        var approveBytes = File.ReadAllBytes(approve);

        var (exit, _, err) = _joiner.Run("", "slot", "accept", approve, "--receipt", receipt);

        Assert.NotEqual(0, exit);
        Assert.Contains("--receipt can't be the approve file.", err);
        Assert.Equal(config, _joiner.ConfigText);
        Assert.True(File.ReadAllBytes(approve).AsSpan().SequenceEqual(approveBytes), "the approve file changed");
        Assert.False(Directory.Exists(_joiner.PathOf("vault")));
    }

    // ------------------------------------------------------------------ #507: the receipt stays out of the config and vault folders

    [Theory]
    [InlineData("config.json")]
    [InlineData("vault/keyring")]
    [InlineData("new-file.json")]
    [InlineData("enrol/../config.json")]
    [InlineData("enrol")]
    public void AReceiptInTheConfigFolder_IsRefused(string name) => AssertReceiptInVaultRefused(_joiner.PathOf(name));

    [SymlinkTheory]
    [InlineData("a link to config.json")]
    [InlineData("a link to a link")]
    [InlineData("a link to a missing file")]
    [InlineData("through a linked folder")]
    public void AReceiptLinkedIntoTheConfigFolder_IsRefused(string how)
    {
        var receipt = F("receipt-link.json");
        switch (how)
        {
            case "a link to config.json":
                File.CreateSymbolicLink(receipt, _joiner.PathOf("config.json"));
                break;
            case "a link to a link":
                File.CreateSymbolicLink(F("middle"), _joiner.PathOf("config.json"));
                File.CreateSymbolicLink(receipt, F("middle"));
                break;
            case "a link to a missing file":
                File.CreateSymbolicLink(receipt, _joiner.PathOf("missing.json"));
                break;
            default:
                Directory.CreateSymbolicLink(F("folder-link"), _joiner.PathOf("."));
                receipt = Path.Combine(F("folder-link"), "config.json");
                break;
        }
        AssertReceiptInVaultRefused(receipt);
    }

    private void AssertReceiptInVaultRefused(string receipt)
    {
        RequestAndApprove();
        var config = _joiner.ConfigText;
        var approve = File.ReadAllBytes(ApprovePath);

        var (exit, _, err) = Accept("--receipt", receipt);

        Assert.NotEqual(0, exit);
        Assert.Contains("The receipt can't be written to", err);
        Assert.Contains("Nothing was changed.", err);
        Assert.Equal(config, _joiner.ConfigText);
        Assert.True(File.ReadAllBytes(ApprovePath).AsSpan().SequenceEqual(approve), "the approve file changed");
        Assert.False(Directory.Exists(_joiner.PathOf("vault")));
        Assert.False(File.Exists(_joiner.PathOf("new-file.json")));
    }

    [Theory]
    [InlineData("keyring")]
    [InlineData("records/receipt.json")]
    public void AReceiptInTheSharedVaultFolder_IsRefused(string name)
    {
        RequestAndApprove();
        var shared = _approver.PathOf("vault");
        var keyring = File.ReadAllBytes(Path.Combine(shared, "keyring"));
        var config = _joiner.ConfigText;

        var (exit, _, err) = Accept("--vault-dir", shared, "--receipt", Path.Combine(shared, name));

        Assert.NotEqual(0, exit);
        Assert.Contains($"that is in {shared}", err);
        Assert.True(File.ReadAllBytes(Path.Combine(shared, "keyring")).AsSpan().SequenceEqual(keyring), "the keyring changed");
        Assert.Equal(config, _joiner.ConfigText);
        Assert.True(File.Exists(ApprovePath), "the approve file is gone");
    }

    /// <summary>A link at <c>enrol</c> is no way around the check: its permission holds for the folder itself.</summary>
    [SymlinkTheory]
    [InlineData("config folder", "config.json")]
    [InlineData("shared vault", "keyring")]
    public void AReceiptThroughALinkedEnrolFolder_IsRefused(string to, string name)
    {
        RequestAndApprove();
        var shared = _approver.PathOf("vault");
        Directory.CreateSymbolicLink(EnrolRoot, to == "shared vault" ? shared : _joiner.PathOf("."));
        var keyring = File.ReadAllBytes(Path.Combine(shared, "keyring"));
        var config = _joiner.ConfigText;

        var (exit, _, err) = Accept("--vault-dir", shared, "--receipt", Path.Combine(EnrolRoot, name));

        Assert.NotEqual(0, exit);
        Assert.Contains("The receipt can't be written to", err);
        Assert.Equal(config, _joiner.ConfigText);
        Assert.True(File.ReadAllBytes(Path.Combine(shared, "keyring")).AsSpan().SequenceEqual(keyring), "the keyring changed");
        Assert.True(File.Exists(ApprovePath), "the approve file is gone");
    }

    [SymlinkTheory]
    [InlineData("itself")]
    [InlineData("each other's insides")]
    public void AReceiptWhoseLinksCantBeFollowed_IsRefused(string loop)
    {
        RequestAndApprove();
        var config = _joiner.ConfigText;
        File.CreateSymbolicLink(F("loop"), loop == "itself" ? F("loop") : Path.Combine(F("other"), "x"));
        if (loop != "itself")
            File.CreateSymbolicLink(F("other"), Path.Combine(F("loop"), "y"));

        var (exit, _, err) = Accept("--receipt", Path.Combine(F("loop"), "receipt.json"));

        Assert.NotEqual(0, exit);
        Assert.Contains("Nothing was changed.", err);
        Assert.Equal(config, _joiner.ConfigText);
        Assert.True(File.Exists(ApprovePath), "the approve file is gone");
    }

    /// <summary>A record-store machine's own vault folder, outside its config folder, without --vault-dir.</summary>
    [Fact]
    public void AReceiptInARecordStoreMachinesOwnVaultFolder_IsRefused()
    {
        var shared = _approver.PathOf("vault");
        _joiner.Ok("", "init", "--vault-dir", shared);
        RequestAndApprove(requestStdin: "yes\n");
        var keyring = File.ReadAllBytes(Path.Combine(shared, "keyring"));

        var (exit, _, err) = Accept("--receipt", Path.Combine(shared, "keyring"));

        Assert.NotEqual(0, exit);
        Assert.Contains($"that is in {shared}", err);
        Assert.True(File.ReadAllBytes(Path.Combine(shared, "keyring")).AsSpan().SequenceEqual(keyring), "the keyring changed");
        Assert.True(File.Exists(ApprovePath), "the approve file is gone");
    }

    /// <summary>The default name is never one of tswap's own files, so an approve file saved in the config folder still works.</summary>
    [Fact]
    public void TheDefaultReceipt_BesideAnApproveFileInTheConfigFolder_IsWritten()
    {
        RequestAndApprove();
        var approve = _joiner.PathOf("approve.json");
        File.Move(ApprovePath, approve);

        AssertJoined(_joiner.Run("", "slot", "accept", approve), _joiner);

        Assert.True(File.Exists(approve + ".receipt.json"), "no receipt");
    }

    /// <summary>Where 'slot enrol' keeps its files, and where its error text sends a user who finishes by hand.</summary>
    [Fact]
    public void AReceiptInAnEnrolmentFolder_IsWritten()
    {
        RequestAndApprove();
        var folder = Path.Combine(EnrolRoot, "abc");
        Directory.CreateDirectory(folder);
        var receipt = Path.Combine(folder, "receipt.json");

        AssertJoined(Accept("--receipt", receipt), _joiner);

        Assert.True(File.Exists(receipt), "no receipt");
    }

    [Fact]
    public void E9_AReceiptThatCantBeWritten_TheApproveFileIsAlreadyDeleted()
    {
        RequestAndApprove();
        var receipt = F("receipt-folder");
        Directory.CreateDirectory(receipt);

        var (exit, _, _) = _joiner.Run("", "slot", "accept", ApprovePath, "--receipt", receipt);

        Assert.NotEqual(0, exit);
        Assert.Null(_joiner.Config.PendingSlotId); // joined: the save came first
        Assert.False(File.Exists(ApprovePath));
    }

    // ------------------------------------------------------------------ E10-E12, E14, E15: the kept ones

    [Fact]
    public void E10_EveryKeptApproveFile_IsDeleted_TheFoldersStay()
    {
        RequestAndApprove();
        var a = KeptApprove("aaaa1111");
        var b = KeptApprove("bbbb2222");
        var receipt = Path.Combine(EnrolRoot, "bbbb2222", "receipt.json");
        File.WriteAllText(receipt, "{}");

        var run = Accept();

        AssertJoined(run, _joiner);
        Assert.False(File.Exists(a));
        Assert.False(File.Exists(b));
        Assert.Contains(SlotCommand.KeptApproveDeletedLine(Path.GetFullPath(a)), run.Out);
        Assert.Contains(SlotCommand.KeptApproveDeletedLine(Path.GetFullPath(b)), run.Out);
        Assert.True(Directory.Exists(Path.Combine(EnrolRoot, "aaaa1111")));
        Assert.True(File.Exists(receipt));
    }

    [Fact]
    public void E11_AKeptFileThatCantBeDeleted_IsANote_TheOtherGoes()
    {
        RequestAndApprove();
        var a = KeptApprove("aaaa1111");
        var b = KeptApprove("bbbb2222");
        _joiner.AcceptSeams = new AcceptFileSeams
        {
            BeforeApproveDelete = p => { if (p == Path.GetFullPath(a)) throw new IOException("device busy"); },
        };

        var run = Accept();

        AssertJoined(run, _joiner);
        Assert.Contains(SlotCommand.ApproveNotDeletedText(Path.GetFullPath(a), "device busy"), run.Err);
        Assert.True(File.Exists(a));
        Assert.False(File.Exists(b));
    }

    [Fact]
    public void E12_AFailedMergeAfterAccept_KeepsTheReceipt_NotTheApproveFile()
    {
        var ssh = new LoopbackSshTransport(_approver, "sudo", "-n", "tswap");
        _joiner.Ssh = ssh;
        ssh.Override = rest => rest is ["slot", "merge", ..] ? new TswapCli.Ssh.SshResult(1, []) : null;

        var (exit, _, _) = _joiner.Run("", "slot", "enrol", "--via", "admin@host", "--batch");

        Assert.NotEqual(0, exit);
        var folder = Assert.Single(Directory.GetDirectories(EnrolRoot));
        Assert.True(File.Exists(Path.Combine(folder, "receipt.json")));
        Assert.False(File.Exists(Path.Combine(folder, "approve.json")));
    }

    [SymlinkFact]
    public void E14_AKeptFileThatIsALink_OnlyTheLinkIsDeleted()
    {
        RequestAndApprove();
        var target = F("kept-target.json");
        File.WriteAllText(target, "{\"kept\":1}");
        Directory.CreateDirectory(Path.Combine(EnrolRoot, "aaaa1111"));
        var link = Path.Combine(EnrolRoot, "aaaa1111", "approve.json");
        File.CreateSymbolicLink(link, target);

        var run = Accept();

        AssertJoined(run, _joiner);
        Assert.Null(new FileInfo(link).LinkTarget);
        Assert.False(File.Exists(link));
        Assert.Equal("{\"kept\":1}", File.ReadAllText(target));
        Assert.Contains(SlotCommand.ApproveLinkNote(Path.GetFullPath(link), Path.GetFullPath(target)), run.Err);
    }

    [SymlinkFact]
    public void E15_AnEnrolFolderThatIsALink_IsNotFollowed()
    {
        RequestAndApprove();
        var elsewhere = F("elsewhere-enrol");
        Directory.CreateDirectory(Path.Combine(elsewhere, "x"));
        var file = Path.Combine(elsewhere, "x", "approve.json");
        File.WriteAllText(file, "{\"kept\":1}");
        Directory.CreateSymbolicLink(EnrolRoot, elsewhere);

        var run = Accept();

        AssertJoined(run, _joiner);
        Assert.Contains($"Note: couldn't look in {Path.GetFullPath(EnrolRoot)} for kept approve files (", run.Err);
        Assert.Equal("{\"kept\":1}", File.ReadAllText(file));
    }

    [Fact]
    public void E15_AnEnrolEntryThatIsAFile_IsANote()
    {
        RequestAndApprove();
        File.WriteAllText(EnrolRoot, "not a folder");

        var run = Accept();

        AssertJoined(run, _joiner);
        Assert.Contains($"Note: couldn't look in {Path.GetFullPath(EnrolRoot)} for kept approve files (", run.Err);
    }

    // ------------------------------------------------------------------ E16: slot request deletes the kept ones too

    public static TheoryData<string> Requests => ["slot request", "slot request --tpm", "slot enrol --fresh"];

    [Theory]
    [MemberData(nameof(Requests))]
    public void E16_ANewRequest_DeletesTheKeptApproveFiles_AfterItsConfigIsSaved(string how)
    {
        var kept = KeptApprove("aaaa1111");
        var full = Path.GetFullPath(kept);
        var savedFirst = false;
        _joiner.AcceptSeams = new AcceptFileSeams
        {
            BeforeApproveDelete = p => { if (p == full) savedFirst = File.Exists(_joiner.ConfigPath) && _joiner.Config.PendingSlotId is not null; },
        };
        (int Exit, string Out, string Err) run;
        switch (how)
        {
            case "slot request":
                run = _joiner.Run("", "slot", "request", RequestPath);
                break;
            case "slot request --tpm":
                _joiner.Tpm = RandomNumberGenerator.GetBytes(32);
                run = _joiner.Run("", "slot", "request", "--tpm", RequestPath);
                break;
            default:
                _joiner.Ssh = new LoopbackSshTransport(_approver, "sudo", "-n", "tswap");
                run = _joiner.Run("", "slot", "enrol", "--via", "admin@host", "--batch", "--fresh");
                break;
        }

        Assert.True(run.Exit == 0, run.Err + run.Out);
        Assert.False(File.Exists(kept));
        Assert.True(savedFirst, "the kept approve file was deleted before the new pending config was saved");
        Assert.Contains(SlotCommand.KeptApproveDeletedLine(full), run.Out);
    }
}
