using System.Security.Cryptography;
using System.Text.Json.Nodes;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using TswapCore.VaultPassword;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T17 task 7, ruling 16: joining a machine with a password slot through <c>slot request --password</c>,
/// <c>slot approve</c> and <c>slot accept</c>. Two <see cref="FleetMachine"/>s: the approver (a TPM vault with
/// the vault password) and the new machine.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public class VaultPasswordJoinTests : IDisposable
{
    /// <summary>Brief T74: every machine of this class runs on one fixed clock (tests never use the real clock).</summary>
    private readonly SettableClock _clock = new(new DateTimeOffset(2026, 12, 4, 10, 0, 0, TimeSpan.Zero));

    private const int SerialB = RecordVaultTestSupport.SerialB;
    private const string Password = "correct horse battery staple";

    private const string NoFolderText =
        "slot request --password needs the shared vault folder (its vault-password file). Enrol without the password and re-enrol this slot later, or pass --vault-dir.";
    private const string RequestDiffersText = "The password typed at 'slot request' differs; run 'slot request' again.";

    private readonly FleetMachine _approver;
    private readonly FleetMachine _joiner;
    private readonly string _files = Directory.CreateTempSubdirectory("tswap-join-pw-").FullName;

    public VaultPasswordJoinTests()
    {
        _approver = new FleetMachine("approver", SimulatedYubiKeyService.WithKeys()) { Time = _clock, Tpm = RandomNumberGenerator.GetBytes(32) };
        _approver.Ok(Password + "\n" + Password + "\n", "init", "--tpm", "--password", "--no-recovery");
        _joiner = new FleetMachine("joiner", SimulatedYubiKeyService.WithKeys(SerialB)) { Time = _clock, Tpm = RandomNumberGenerator.GetBytes(32) };
    }

    public void Dispose()
    {
        _approver.Dispose();
        _joiner.Dispose();
        Directory.Delete(_files, true);
    }

    private string RequestPath => Path.Combine(_files, "request.json");
    private string ApprovePath => Path.Combine(_files, "approve.json");

    private byte[] ApproverVaultPasswordBytes => File.ReadAllBytes(PasswordVaultTestSupport.VaultPasswordPath(_approver));

    private void Approve()
    {
        // The approver unlocks its own password slot at the terminal prompt.
        var (exit, _, err) = _approver.RunOnTerminal(Password + "\n", "slot", "approve", RequestPath, ApprovePath);
        Assert.True(exit == 0, err);
    }

    private void RequestTpm(string requestPassword)
    {
        var (exit, _, err) = _joiner.Run(requestPassword + "\n", "slot", "request", "--tpm", "--password", "--vault-dir", _approver.VaultDir!, RequestPath);
        Assert.True(exit == 0, err);
    }

    private static Slot OwnSlot(FleetMachine m)
    {
        var id = Convert.FromBase64String(m.Config.KeyringSlotId!);
        return m.Keyring.Slots.Single(s => s.SlotId.AsSpan().SequenceEqual(id));
    }

    [Fact]
    public void RequestTpmWithPassword_ApproveAccept_Joins_AndUnlocksWithThePassword()
    {
        _approver.RunOnTerminal(Password + "\n", "create", "db");
        RequestTpm(Password);
        Assert.Equal(Convert.ToBase64String(ApproverVaultPasswordBytes), _joiner.Config.PendingVaultPassword);
        Approve();

        var (exit, _, err) = _joiner.Run(Password + "\n", "slot", "accept", ApprovePath);

        Assert.True(exit == 0, err);
        Assert.True(SlotPassword.Requires(OwnSlot(_joiner)));
        Assert.Null(_joiner.Config.PendingVaultPassword);
        // The joined machine opens its own copy with its TPM and the password, and not without it.
        var (unlockExit, _, unlockErr) = _joiner.RunOnTerminal(Password + "\n", "names");
        Assert.True(unlockExit == 0, unlockErr);
        var (wrongExit, _, wrongErr) = _joiner.RunOnTerminal("not the password\n", "names");
        Assert.NotEqual(0, wrongExit);
        Assert.Contains(VaultPasswordMessages.WrongPasswordKdf, wrongErr);
    }

    [Fact]
    public void RequestWithPassword_NoFolder_RefusesWithRuling16Text()
    {
        var (exit, _, err) = _joiner.Run(Password + "\n", "slot", "request", "--tpm", "--password", RequestPath);

        Assert.NotEqual(0, exit);
        Assert.Contains(NoFolderText, err);
        Assert.False(File.Exists(RequestPath));
        Assert.False(File.Exists(_joiner.ConfigPath));
    }

    [Fact]
    public void RequestWithPassword_FolderWithoutVaultPasswordFile_SaysHowToCreateTheFirstPassword()
    {
        using var plain = new FleetMachine("plain") { Time = _clock, Tpm = RandomNumberGenerator.GetBytes(32) };
        plain.Ok("", "init", "--tpm", "--no-password", "--no-recovery");

        var (exit, _, err) = _joiner.Run(Password + "\n", "slot", "request", "--tpm", "--password", "--vault-dir", plain.VaultDir!, RequestPath);

        Assert.NotEqual(0, exit);
        // Brief T24 (sanctioned): this scenario is task 3's case (e), which issue #309 comments 2 and 3 ask for.
        Assert.Contains(TswapCli.Commands.SlotCommand.RequestNoPasswordYetText(Path.GetFullPath(plain.VaultDir!), "tswap"), err);
        Assert.False(File.Exists(RequestPath));
    }

    [Fact]
    public void Accept_WrongPassword_RefusesAfterOneTpmTry()
    {
        RequestTpm(Password);
        Approve();
        List<string> calls = [];

        int exit;
        string err;
        using (SimulatedHardwareService.ObserveCalls((backend, call) => calls.Add($"{backend}:{call}")))
            (exit, _, err) = _joiner.Run("not the password\n", "slot", "accept", ApprovePath);

        Assert.NotEqual(0, exit);
        Assert.Contains(TswapCli.Commands.SlotCommand.AcceptPendingPasswordText, err);
        Assert.Single(calls, c => c == "Tpm:Unlock"); // brief T74: the verifier needs K_v, which needs the TPM's KEK first
        Assert.NotNull(_joiner.Config.PendingSlotId); // still pending: nothing was accepted
        Assert.False(Directory.Exists(Path.Combine(_joiner.Dir, "vault")));
    }

    [Fact]
    public void Accept_DifferentPasswordAtRequest_SaysRequestAgain()
    {
        RequestTpm("a different password");
        Approve();

        var (exit, _, err) = _joiner.Run(Password + "\n", "slot", "accept", ApprovePath);

        Assert.NotEqual(0, exit);
        Assert.Contains(RequestDiffersText, err);
        Assert.NotNull(_joiner.Config.PendingSlotId);
    }

    [Fact]
    public void Accept_VaultPasswordFilesDiffer_Refuses()
    {
        RequestTpm(Password);
        Approve();
        // The approve file carries another vault-password file (one byte of the salt changed).
        var approve = JsonNode.Parse(File.ReadAllText(ApprovePath))!.AsObject();
        var other = Convert.FromBase64String(approve["VaultPassword"]!.GetValue<string>());
        other[40] ^= 1;
        approve["VaultPassword"] = Convert.ToBase64String(other);
        File.WriteAllText(ApprovePath, approve.ToJsonString());
        var configBefore = _joiner.ConfigText;

        var (exit, _, err) = _joiner.Run(Password + "\n", "slot", "accept", ApprovePath);

        Assert.NotEqual(0, exit);
        Assert.Contains("vault-password", err);
        Assert.Contains("differ", err);
        Assert.Equal(configBefore, _joiner.ConfigText);
        Assert.Equal(0, _joiner.LastConsole!.Reads); // refused before asking for the password
    }

    [Fact]
    public void Accept_TargetFolderHasAnotherVaultPasswordFile_Refuses()
    {
        RequestTpm(Password);
        Approve();
        // The shared folder's file changed after the request (it is not the one the request recorded).
        var path = PasswordVaultTestSupport.VaultPasswordPath(_approver);
        var other = File.ReadAllBytes(path);
        other[40] ^= 1;
        File.WriteAllBytes(path, other);

        var (exit, _, err) = _joiner.Run(Password + "\n", "slot", "accept", ApprovePath, "--vault-dir", _approver.VaultDir!);

        Assert.NotEqual(0, exit);
        Assert.Contains("differ", err);
        Assert.NotNull(_joiner.Config.PendingSlotId);
    }

    [Fact]
    public void PlainAccept_WritesVaultPasswordIntoTheNewFolder()
    {
        RequestTpm(Password);
        Approve();

        _joiner.Ok(Password + "\n", "slot", "accept", ApprovePath);

        Assert.Equal(ApproverVaultPasswordBytes, File.ReadAllBytes(PasswordVaultTestSupport.VaultPasswordPath(_joiner)));
    }

    [Fact]
    public void AcceptIntoTheSharedFolder_KeepsItsVaultPasswordFile()
    {
        RequestTpm(Password);
        Approve();
        var before = ApproverVaultPasswordBytes;

        _joiner.Ok(Password + "\n", "slot", "accept", ApprovePath, "--vault-dir", _approver.VaultDir!);

        Assert.Equal(before, ApproverVaultPasswordBytes);
        Assert.True(SlotPassword.Requires(OwnSlot(_joiner)));
        var (exit, _, err) = _joiner.RunOnTerminal(Password + "\n", "names");
        Assert.True(exit == 0, err);
    }

    // Brief T74 post-merge amendment, item 1 (#493): the password prompts T74 adds, at a YubiKey request and at accept,
    // name the vault folder, as main's other prompts do since T71.
    [Fact]
    public void YubiKeyPasswordRequestAndAccept_PromptsNameTheVaultFolder()
    {
        var folder = Path.GetFullPath(_approver.VaultDir!);
        var prompt = TswapCli.TerminalPasswordProvider.Prompt(folder);

        var (requestExit, _, requestErr) = _joiner.Run(Password + "\n", "slot", "request", "--password", "--vault-dir", folder, RequestPath);
        Assert.True(requestExit == 0, requestErr);
        Approve();
        var (acceptExit, _, acceptErr) = _joiner.Run(Password + "\n", "slot", "accept", ApprovePath, "--vault-dir", folder);

        Assert.True(acceptExit == 0, acceptErr);
        Assert.Contains(prompt, requestErr);
        Assert.Contains(prompt, acceptErr);
    }

    [Fact]
    public void RequestYubiKeyWithPassword_AcceptDerivesV2Kek()
    {
        _approver.RunOnTerminal(Password + "\n", "create", "db");
        // Brief T74 D4: a YubiKey password request asks for the password, and seals the pending key with the v2 KEK.
        var (requestExit, _, requestErr) = _joiner.Run(Password + "\n", "slot", "request", "--password", "--vault-dir", _approver.VaultDir!, RequestPath);
        Assert.True(requestExit == 0, requestErr);
        Assert.Contains(TswapCli.TerminalPasswordProvider.PromptStart, requestErr);
        var pendingBlob = YubiKeySlotBlob.Decode(Convert.FromBase64String(_joiner.Config.PendingSlotHwBlob!));
        Assert.True(pendingBlob.RequiresPassword);
        Approve();

        var (exit, _, err) = _joiner.Run(Password + "\n", "slot", "accept", ApprovePath);

        Assert.True(exit == 0, err);
        var own = OwnSlot(_joiner);
        Assert.True(YubiKeySlotBlob.Decode(own.HwBlob!).RequiresPassword);
        // KEK_slot is the v2 derivation from the key's response and the stretched password: it unwraps the slot.
        var file = VaultPasswordFile.Decode(File.ReadAllBytes(PasswordVaultTestSupport.VaultPasswordPath(_joiner)), _joiner.Keyring.VaultId);
        using var stretched = VaultPasswordKdf.Stretch(Password, file.Salt, file.Params);
        var response = _joiner.Keys.Challenge(SerialB, pendingBlob.ChallengeString);
        var kek = YubiKeySlotKek.DeriveV2(response, stretched, pendingBlob.Salt, own.SlotId);
        var keyring = _joiner.Keyring;
        Assert.Equal(_approver.Keyring.VaultId, keyring.VaultId);
        var payload = SlotPayloadWrap.Unwrap(own.Wrapped, kek, keyring.FormatVersion, keyring.VaultId, keyring.K, own.SlotId);
        Assert.Equal(32, SlotSecretPayload.Decode(payload).VaultKey.Length);
        // And through the CLI, with the password typed at the prompt.
        var (namesExit, _, namesErr) = _joiner.RunOnTerminal(Password + "\n", "names");
        Assert.True(namesExit == 0, namesErr);
    }

    [Fact]
    public void ApproveFile_UnknownMember_IsIgnored()
    {
        RequestTpm(Password);
        Approve();
        var json = JsonNode.Parse(File.ReadAllText(ApprovePath))!.AsObject();
        json["SomeFutureMember"] = "ignored by this reader";

        var approve = SlotEnrolmentFileCodec.DeserializeApprove(json.ToJsonString());

        Assert.Equal(Convert.ToBase64String(ApproverVaultPasswordBytes), approve.VaultPassword);
    }

    [Fact]
    public void Approve_PasswordFreeRequest_FromAPasswordVault_CarriesTheFile_AndAcceptWritesIt()
    {
        // A password-free request: the new machine's copy still gets the vault's file (its other slots need it).
        var (requestExit, _, requestErr) = _joiner.Run("", "slot", "request", "--tpm", "--no-password", RequestPath);
        Assert.True(requestExit == 0, requestErr);
        Approve();

        var (exit, _, err) = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.True(exit == 0, err);
        Assert.False(SlotPassword.Requires(OwnSlot(_joiner)));
        Assert.Equal(ApproverVaultPasswordBytes, File.ReadAllBytes(PasswordVaultTestSupport.VaultPasswordPath(_joiner)));
        Assert.Equal(0, _joiner.LastConsole!.Reads);
    }

    /// <summary>A well-formed vault-password file for the approver's vault id, made with another vault key.</summary>
    private byte[] VaultPasswordOfAnotherKey()
    {
        var real = VaultPasswordFile.Decode(ApproverVaultPasswordBytes, _approver.Keyring.VaultId);
        using var stretched = VaultPasswordKdf.Stretch(Password, real.Salt, real.Params);
        return VaultPasswordFile.Create(RandomNumberGenerator.GetBytes(32), real.VaultId, stretched, real.Salt, real.Params).Encode();
    }

    private void RequestTpmWithoutPassword()
    {
        var (exit, _, err) = _joiner.Run("", "slot", "request", "--tpm", "--no-password", RequestPath);
        Assert.True(exit == 0, err);
    }

    // The approve file's vault-password copy is not covered by the K_v wrap: accept checks its key check against the
    // K_v it unwrapped before it writes the copy into a folder that has none.
    [Fact]
    public void Accept_ApproveFilesVaultPasswordOfAnotherKey_Refuses_AndWritesNothing()
    {
        RequestTpmWithoutPassword();
        Approve();
        var approve = JsonNode.Parse(File.ReadAllText(ApprovePath))!.AsObject();
        approve["VaultPassword"] = Convert.ToBase64String(VaultPasswordOfAnotherKey());
        File.WriteAllText(ApprovePath, approve.ToJsonString());
        var configBefore = _joiner.ConfigText;

        var (exit, _, err) = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.NotEqual(0, exit);
        Assert.Contains(TswapCli.Commands.SlotCommand.AcceptApproveVaultPasswordNotOfKeyText, err);
        Assert.Equal(configBefore, _joiner.ConfigText); // still pending, no slot
        Assert.NotNull(_joiner.Config.PendingSlotId);
        Assert.Null(_joiner.Config.Keyring);
        Assert.False(Directory.Exists(Path.Combine(_joiner.Dir, "vault"))); // no vault folder, so no vault-password file
        Assert.True(File.Exists(ApprovePath));
        Assert.False(File.Exists(ApprovePath + ".receipt.json"));
    }

    // A copy dropped on the way can't be refused (an approve file from a vault without a password has none either),
    // but the keyring it brings still has the approver's password slot: accept says the password data is missing.
    [Fact]
    public void Accept_ApproveFilesVaultPasswordDroppedInTransit_JoinsAndWarns()
    {
        RequestTpmWithoutPassword();
        Approve();
        var approve = JsonNode.Parse(File.ReadAllText(ApprovePath))!.AsObject();
        Assert.True(approve.Remove("VaultPassword"));
        File.WriteAllText(ApprovePath, approve.ToJsonString());

        var (exit, stdout, err) = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.True(exit == 0, err);
        Assert.Contains(TswapCli.Commands.SlotCommand.AcceptNoVaultPasswordDataText, stdout);
    }

    [Fact]
    public void Accept_WithTheApproveFilesVaultPassword_DoesNotWarnOfMissingPasswordData()
    {
        RequestTpmWithoutPassword();
        Approve();

        var (exit, stdout, err) = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.True(exit == 0, err);
        Assert.DoesNotContain(TswapCli.Commands.SlotCommand.AcceptNoVaultPasswordDataText, stdout);
    }

    [Fact]
    public void Accept_ApproveFilesVaultPasswordEditedInTransit_Refuses()
    {
        RequestTpmWithoutPassword();
        Approve();
        var approve = JsonNode.Parse(File.ReadAllText(ApprovePath))!.AsObject();
        var edited = Convert.FromBase64String(approve["VaultPassword"]!.GetValue<string>());
        edited[40] ^= 1; // one byte of the salt
        approve["VaultPassword"] = Convert.ToBase64String(edited);
        File.WriteAllText(ApprovePath, approve.ToJsonString());

        var (exit, _, err) = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.NotEqual(0, exit);
        Assert.Contains(TswapCli.Commands.SlotCommand.AcceptApproveVaultPasswordNotOfKeyText, err);
        Assert.NotNull(_joiner.Config.PendingSlotId);
        Assert.False(Directory.Exists(Path.Combine(_joiner.Dir, "vault")));
    }

    [Fact]
    public void AcceptIntoAFolder_WhoseVaultPasswordFileIsOfAnotherKey_Refuses_AndWritesNothing()
    {
        RequestTpmWithoutPassword();
        Approve();
        // After the approve: the shared folder's file is replaced by one made with another vault key.
        var path = PasswordVaultTestSupport.VaultPasswordPath(_approver);
        var other = VaultPasswordOfAnotherKey();
        File.WriteAllBytes(path, other);
        var keyringBefore = File.ReadAllBytes(Path.Combine(_approver.VaultDir!, RecordVaultStore.KeyringFileName));
        var configBefore = _joiner.ConfigText;

        var (exit, _, err) = _joiner.Run("", "slot", "accept", ApprovePath, "--vault-dir", _approver.VaultDir!);

        Assert.NotEqual(0, exit);
        Assert.Contains(TswapCli.Commands.SlotCommand.AcceptFolderVaultPasswordNotOfKeyText, err);
        Assert.Contains("Restore the folder's vault-password file from another machine or a backup, or have the request approved again.", err);
        Assert.Equal(configBefore, _joiner.ConfigText);
        Assert.Empty(_joiner.Backups);
        Assert.Equal(keyringBefore, File.ReadAllBytes(Path.Combine(_approver.VaultDir!, RecordVaultStore.KeyringFileName)));
        Assert.Equal(other, File.ReadAllBytes(path));
        Assert.True(File.Exists(ApprovePath));
    }

    // Review of the crypto hardening, item 14: a folder of another vault is refused as that (the wrong-vault text), not
    // through its vault-password file ("unusable": its vault id is not this vault's), and before anything is written.
    [Fact]
    public void AcceptIntoAnotherVaultsFolder_GivesTheWrongVaultRefusal_AndWritesNothing()
    {
        using var other = new FleetMachine("other", SimulatedYubiKeyService.WithKeys()) { Time = _clock, Tpm = RandomNumberGenerator.GetBytes(32) };
        other.Ok(Password + "\n" + Password + "\n", "init", "--tpm", "--password", "--no-recovery");
        RequestTpmWithoutPassword();
        Approve();
        var keyringPath = Path.Combine(other.VaultDir!, RecordVaultStore.KeyringFileName);
        var keyringBefore = File.ReadAllBytes(keyringPath);
        var passwordBefore = File.ReadAllBytes(PasswordVaultTestSupport.VaultPasswordPath(other));
        var configBefore = _joiner.ConfigText;

        var (exit, _, err) = _joiner.Run("", "slot", "accept", ApprovePath, "--vault-dir", other.VaultDir!);

        Assert.NotEqual(0, exit);
        Assert.Contains("The shared folder's keyring belongs to another vault", err);
        Assert.DoesNotContain("unusable", err);
        Assert.Equal(configBefore, _joiner.ConfigText);
        Assert.Empty(_joiner.Backups);
        Assert.Equal(keyringBefore, File.ReadAllBytes(keyringPath));
        Assert.Equal(passwordBefore, File.ReadAllBytes(PasswordVaultTestSupport.VaultPasswordPath(other)));
        Assert.True(File.Exists(ApprovePath));
    }

    /// <summary>Another vault with a password, as the approver's.</summary>
    private FleetMachine OtherVault()
    {
        var other = new FleetMachine("other", SimulatedYubiKeyService.WithKeys()) { Time = _clock, Tpm = RandomNumberGenerator.GetBytes(32) };
        other.Ok(Password + "\n" + Password + "\n", "init", "--tpm", "--password", "--no-recovery");
        return other;
    }

    /// <summary>#504: a password request names its vault, and a machine of another vault refuses it before its unlock.</summary>
    [Theory]
    [InlineData("--tpm")]
    [InlineData(null)]
    public void Approve_APasswordRequestForAnotherVault_Refuses_WithoutUnlocking(string? backend)
    {
        using var other = OtherVault();
        var (requested, _, requestErr) = _joiner.Run(Password + "\n",
            ["slot", "request", .. backend is null ? Array.Empty<string>() : [backend], "--password", "--vault-dir", _approver.VaultDir!, RequestPath]);
        Assert.True(requested == 0, requestErr);
        Assert.Equal(Convert.ToBase64String(_approver.Keyring.VaultId), JsonNode.Parse(File.ReadAllText(RequestPath))!["VaultId"]!.GetValue<string>());
        var configBefore = other.ConfigText;

        List<string> calls = [];
        (int Exit, string Out, string Err) run;
        using (SimulatedHardwareService.ObserveCalls((b, call) => calls.Add($"{b}:{call}")))
            run = other.RunOnTerminal(Password + "\n", "slot", "approve", RequestPath, ApprovePath);

        Assert.NotEqual(0, run.Exit);
        Assert.Contains(TswapCli.Commands.SlotCommand.RequestForAnotherVaultText, run.Err);
        Assert.Empty(calls);
        Assert.False(File.Exists(ApprovePath));
        Assert.Equal(configBefore, other.ConfigText);

        Approve(); // the vault it is for still approves it
    }

    /// <summary>#504: a request without the password names no vault: it may be accepted into any vault's folder.</summary>
    [Fact]
    public void Request_WithoutAPassword_NamesNoVault()
    {
        RequestTpmWithoutPassword();

        Assert.False(JsonNode.Parse(File.ReadAllText(RequestPath))!.AsObject().ContainsKey("VaultId"));
    }

    [Theory]
    [InlineData("AAAA")]
    [InlineData("not base64")]
    public void Approve_ARequestWithAMalformedVaultId_Refuses(string vaultId)
    {
        RequestTpm(Password);
        var request = JsonNode.Parse(File.ReadAllText(RequestPath))!;
        request["VaultId"] = vaultId;
        File.WriteAllText(RequestPath, request.ToJsonString());

        var (exit, _, err) = _approver.RunOnTerminal(Password + "\n", "slot", "approve", RequestPath, ApprovePath);

        Assert.NotEqual(0, exit);
        Assert.Contains("slot request file's vault id", err);
        Assert.False(File.Exists(ApprovePath));
    }

    /// <summary>
    /// #504: a machine that uses a vault folder accepts no approve file of another vault into it, and learns so before its
    /// hardware is used and before that vault's vault-password file is written there. With <c>--vault-dir</c> it can join
    /// the other vault.
    /// </summary>
    [Fact]
    public void AcceptOfAnotherVault_IntoTheFolderInUse_RefusesBeforeTheHardware_AndWritesNothing()
    {
        _joiner.Ok("", "init", "--tpm", "--no-password", "--no-recovery");
        var (requested, _, requestErr) = _joiner.Run("y\n", "slot", "request", "--tpm", "--no-password", RequestPath);
        Assert.True(requested == 0, requestErr);
        Approve();
        var ownFolder = _joiner.VaultDir!;
        var configBefore = _joiner.ConfigText;
        var keyringBefore = File.ReadAllBytes(Path.Combine(ownFolder, RecordVaultStore.KeyringFileName));

        List<string> calls = [];
        (int Exit, string Out, string Err) run;
        using (SimulatedHardwareService.ObserveCalls((b, call) => calls.Add($"{b}:{call}")))
            run = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.NotEqual(0, run.Exit);
        Assert.Empty(calls);
        Assert.Contains(TswapCli.Commands.SlotCommand.ApproveOfAnotherVaultText, run.Err);
        Assert.Equal(configBefore, _joiner.ConfigText);
        Assert.Equal(keyringBefore, File.ReadAllBytes(Path.Combine(ownFolder, RecordVaultStore.KeyringFileName)));
        Assert.False(File.Exists(PasswordVaultTestSupport.VaultPasswordPath(_joiner)));

        var (exit, _, err) = _joiner.Run("", "slot", "accept", ApprovePath, "--vault-dir", _approver.VaultDir!);
        Assert.True(exit == 0, err);
    }

    /// <summary>#504 (review): the same vault id with another k or keyring version is another vault, too.</summary>
    [Theory]
    [InlineData("K")]
    [InlineData("KeyringFormatVersion")]
    public void AcceptOfAKeyringWithAnotherKOrVersion_IntoTheFolderInUse_RefusesBeforeTheHardware_AndWritesNothing(string field)
    {
        _joiner.Ok("", "init", "--tpm", "--no-password", "--no-recovery");
        var (requested, _, requestErr) = _joiner.Run("y\n", "slot", "request", "--tpm", "--no-password", RequestPath);
        Assert.True(requested == 0, requestErr);
        Approve();
        var own = RecordVaultStore.ForFolder(_joiner.VaultDir!, _joiner.Config).ReadKeyring();
        var approve = JsonNode.Parse(File.ReadAllText(ApprovePath))!.AsObject();
        approve["VaultId"] = Convert.ToBase64String(own.VaultId);
        // Another vault's vault-password file would be refused first, by an older check.
        approve.Remove("VaultPassword");
        if (field == "K")
            approve["K"] = own.K + 1;
        else // this machine's keyring is the older one: an approve file of that version can't carry the TPM slot's blob
            File.WriteAllBytes(Path.Combine(_joiner.VaultDir!, RecordVaultStore.KeyringFileName), KeyringCodec.Encode(own with
            {
                FormatVersion = KeyringFormat.KeyringFormatVersionWithoutHwBlob,
                Slots = [.. own.Slots.Select(s => s with { HwBlob = null })],
            }));
        File.WriteAllText(ApprovePath, approve.ToJsonString());
        var configBefore = _joiner.ConfigText;
        var keyringPath = Path.Combine(_joiner.VaultDir!, RecordVaultStore.KeyringFileName);
        var keyringBefore = File.ReadAllBytes(keyringPath);

        List<string> calls = [];
        (int Exit, string Out, string Err) run;
        using (SimulatedHardwareService.ObserveCalls((b, call) => calls.Add($"{b}:{call}")))
            run = _joiner.Run("", "slot", "accept", ApprovePath);

        Assert.NotEqual(0, run.Exit);
        Assert.Empty(calls);
        Assert.Contains(TswapCli.Commands.SlotCommand.ApproveOfAnotherVaultText, run.Err);
        Assert.Equal(configBefore, _joiner.ConfigText);
        Assert.Equal(keyringBefore, File.ReadAllBytes(keyringPath));
        Assert.False(File.Exists(PasswordVaultTestSupport.VaultPasswordPath(_joiner)));
    }

    // Review of the crypto hardening, item 2: nothing binds the approve file's slot list. An id in it twice, or the new
    // slot's own id in it, would make a keyring the codec refuses, found only after the write: refused where the file
    // is read, before any write or config backup.
    [Theory]
    // The new slot's own id already in the approver's keyring: approving the same request again can't help, so that case
    // says to request again (review of #618 round 2, GLM N4).
    [InlineData(false, "is in its slot list more than once", "Have the request approved again. Nothing was changed.")]
    [InlineData(true, "is also in its slot list", "Run 'tswap slot request' again on this machine and have the new request approved. Nothing was changed.")]
    public void Accept_ApproveFileWithARepeatedSlotId_Refuses_BeforeAnyWriteOrBackup(bool asTheNewSlot, string expected, string next)
    {
        RequestTpmWithoutPassword();
        Approve();
        var approve = JsonNode.Parse(File.ReadAllText(ApprovePath))!.AsObject();
        var slots = approve["ExistingSlots"]!.AsArray();
        var copy = JsonNode.Parse(slots[0]!.ToJsonString())!.AsObject();
        if (asTheNewSlot)
            copy["SlotId"] = approve["NewSlotId"]!.GetValue<string>();
        slots.Add(copy);
        File.WriteAllText(ApprovePath, approve.ToJsonString());
        var configBefore = _joiner.ConfigText;
        var keyringBefore = File.ReadAllBytes(Path.Combine(_approver.VaultDir!, RecordVaultStore.KeyringFileName));

        var (exit, _, err) = _joiner.Run("", "slot", "accept", ApprovePath, "--vault-dir", _approver.VaultDir!);

        Assert.NotEqual(0, exit);
        Assert.Contains("Malformed slot approve file: ", err);
        Assert.Contains(expected, err);
        Assert.Contains(next, err);
        Assert.Equal(configBefore, _joiner.ConfigText);
        Assert.Empty(_joiner.Backups);
        Assert.Equal(keyringBefore, File.ReadAllBytes(Path.Combine(_approver.VaultDir!, RecordVaultStore.KeyringFileName)));
        Assert.False(File.Exists(ApprovePath + ".receipt.json"));
    }

    [Fact]
    public void AcceptIntoTheSharedFolder_PasswordFreeRequest_GenuineFiles_Joins()
    {
        RequestTpmWithoutPassword();
        Approve();
        var before = ApproverVaultPasswordBytes;

        _joiner.Ok("", "slot", "accept", ApprovePath, "--vault-dir", _approver.VaultDir!);

        Assert.Equal(before, ApproverVaultPasswordBytes);
        Assert.False(SlotPassword.Requires(OwnSlot(_joiner)));
    }
}
