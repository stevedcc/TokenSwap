using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using TswapCore.VaultPassword;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T74 task 2 (#498): the pending slot's private key is sealed under the finished slot's own <c>KEK_slot</c>.
/// P1 (the invariant: the key is never anywhere in the clear), P2 (accept, shape by shape) and Z (every secret released
/// zeroed, once). The approver is a TPM password vault with a password-free YubiKey slot too (so a batch
/// <c>slot enrol</c> can approve without a prompt); the joiner has YubiKey B and, per shape, a TPM or Secure Enclave.
/// Clocks are fixed at <see cref="T0"/>. No failure text carries a secret: only shape, place and encoding names.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public class PendingSlotKeyCustodyTests : IDisposable
{
    private const string Password = "correct horse battery staple";
    private const string OtherPassword = "a different password";
    private const int SerialA = RecordVaultTestSupport.SerialA;
    private const int SerialB = RecordVaultTestSupport.SerialB;
    private static readonly DateTimeOffset T0 = new(2026, 12, 4, 10, 0, 0, TimeSpan.Zero);

    public enum Shape { YubiKeyTouch, YubiKeyNoTouch, YubiKeyPassword, Tpm, TpmPassword, SecureEnclaveTouch, SecureEnclaveNoTouch, SecureEnclavePassword }

    private readonly SettableClock _clock = new(T0);
    private readonly FleetMachine _approver;
    private readonly FleetMachine _joiner;
    private readonly byte[] _vaultKey;
    private readonly string _files = Directory.CreateTempSubdirectory("tswap-custody-").FullName;

    public PendingSlotKeyCustodyTests()
    {
        _approver = new FleetMachine("custody-approver", SimulatedYubiKeyService.WithKeys(SerialA))
        {
            Tpm = RandomNumberGenerator.GetBytes(32), Time = _clock,
        };
        _vaultKey = PasswordVaultTestSupport.InitTpmPasswordVault(_approver, Password);
        var (exit, stdout, stderr) = _approver.RunOnTerminal(Password + "\n", "slot", "add", "--yubikey", "--no-password");
        Assert.True(exit == 0, stderr + stdout);
        _joiner = new FleetMachine("custody-joiner", SimulatedYubiKeyService.WithKeys(SerialB)) { Time = _clock };
    }

    public void Dispose()
    {
        _approver.Dispose();
        _joiner.Dispose();
        Directory.Delete(_files, true);
    }

    private string File(string name) => Path.Combine(_files, name);

    private static bool IsYubiKey(Shape s) => s is Shape.YubiKeyTouch or Shape.YubiKeyNoTouch or Shape.YubiKeyPassword;
    private static bool HasPassword(Shape s) => s is Shape.YubiKeyPassword or Shape.TpmPassword or Shape.SecureEnclavePassword;

    private static HardwareBackend Backend(Shape s) => s switch
    {
        Shape.Tpm or Shape.TpmPassword => HardwareBackend.Tpm,
        Shape.SecureEnclaveTouch or Shape.SecureEnclaveNoTouch or Shape.SecureEnclavePassword => HardwareBackend.SecureEnclave,
        _ => HardwareBackend.YubiKey,
    };

    private void GiveTheJoiner(Shape s)
    {
        if (Backend(s) == HardwareBackend.Tpm)
            _joiner.Tpm ??= RandomNumberGenerator.GetBytes(32);
        if (Backend(s) == HardwareBackend.SecureEnclave)
            _joiner.SecureEnclave ??= RandomNumberGenerator.GetBytes(32);
        if (s == Shape.YubiKeyNoTouch)
            _joiner.Keys.SetTouch(SerialB, false);
    }

    private string[] RequestFlags(Shape s)
    {
        List<string> flags = s switch
        {
            Shape.Tpm or Shape.TpmPassword => ["--tpm"],
            Shape.SecureEnclaveTouch or Shape.SecureEnclavePassword => ["--secure-enclave", "--with-touch"],
            Shape.SecureEnclaveNoTouch => ["--secure-enclave", "--no-touch"],
            _ => [],
        };
        if (HasPassword(s))
            flags.AddRange(["--password", "--vault-dir", _approver.VaultDir!]);
        return [.. flags];
    }

    private (int Exit, string Out, string Err) Request(Shape s, string file, string stdin = "", string? password = Password)
    {
        GiveTheJoiner(s);
        return _joiner.Run(stdin + (HasPassword(s) ? password + "\n" : ""), ["slot", "request", .. RequestFlags(s), file]);
    }

    private (int Exit, string Out, string Err) Approve(string request, string approve) =>
        _approver.Run("", "slot", "approve", request, approve);

    private (int Exit, string Out, string Err) Accept(Shape s, string approve, string? password = Password) =>
        _joiner.Run(HasPassword(s) ? password + "\n" : "", "slot", "accept", approve);

    // ------------------------------------------------------------------ recovering the pending key the test's own way

    private VaultPasswordFile ApproverPasswordFile =>
        VaultPasswordFile.Decode(System.IO.File.ReadAllBytes(PasswordVaultTestSupport.VaultPasswordPath(_approver)), _approver.Keyring.VaultId);

    private StretchedPassword Stretched(string password)
    {
        var file = ApproverPasswordFile;
        return VaultPasswordKdf.Stretch(password, file.Salt, file.Params);
    }

    /// <summary>KEK_slot of the pending request in <paramref name="pending"/>, recovered without tswap's commands.</summary>
    private byte[] RecoverKek(Shape s, Config pending, string? password)
    {
        var slotId = Convert.FromBase64String(pending.PendingSlotId!);
        VaultPasswordProvider? provider = password is null ? null : () => Stretched(password);
        if (IsYubiKey(s))
        {
            var blob = YubiKeySlotBlob.Decode(Convert.FromBase64String(pending.PendingSlotHwBlob!));
            return password is null && blob.RequiresPassword
                ? YubiKeySlotKek.Derive(_joiner.Keys.Challenge(SerialB, blob.ChallengeString), blob.Salt, slotId)
                : YubiKeySlotKek.Recover(_joiner.Keys, blob, slotId, provider);
        }
        var key = Backend(s) == HardwareBackend.Tpm ? _joiner.Tpm! : _joiner.SecureEnclave!;
        return new SimulatedHardwareService(Backend(s), key).Unlock(pending with { Keyring = null }, _ => 0, provider);
    }

    private static EnrolmentTimes PendingTimes(Config pending) =>
        new(pending.PendingRequestCreatedAt!.Value, pending.PendingRequestValidForSeconds!.Value);

    private static byte[] Unseal(Config pending, byte[] kek) => PendingSlotKeySeal.Unseal(
        Convert.FromBase64String(pending.PendingSlotSealedKey!), kek, Convert.FromBase64String(pending.PendingSlotId!),
        Convert.FromBase64String(pending.PendingSlotPublicKey!), PendingTimes(pending));

    private byte[] PendingKey(Shape s, Config pending) => Unseal(pending, RecoverKek(s, pending, HasPassword(s) ? Password : null));

    // ------------------------------------------------------------------ the byte search

    private static IEnumerable<(string Encoding, byte[] Needle)> Encodings(byte[] secret)
    {
        yield return ("raw", secret);
        var b64 = Convert.ToBase64String(secret);
        yield return ("base64", Encoding.UTF8.GetBytes(b64));
        yield return ("base64 without padding", Encoding.UTF8.GetBytes(b64.TrimEnd('=')));
        yield return ("base64url", Encoding.UTF8.GetBytes(b64.TrimEnd('=').Replace('+', '-').Replace('/', '_')));
        yield return ("lower-case hex", Encoding.UTF8.GetBytes(Convert.ToHexStringLower(secret)));
        yield return ("upper-case hex", Encoding.UTF8.GetBytes(Convert.ToHexString(secret)));
        yield return ("base64 as JSON escapes it", Encoding.UTF8.GetBytes(b64.Replace("+", "\\u002B")));
    }

    private readonly List<(string Place, byte[] Content)> _outputs = [];

    private void Keep(string label, (int Exit, string Out, string Err) run)
    {
        _outputs.Add(($"{label} stdout", Encoding.UTF8.GetBytes(run.Out)));
        _outputs.Add(($"{label} stderr", Encoding.UTF8.GetBytes(run.Err)));
    }

    private IEnumerable<(string Place, byte[] Content)> Places(params string[] extraFiles)
    {
        foreach (var path in Directory.EnumerateFiles(_joiner.Dir, "*", SearchOption.AllDirectories))
            if (new FileInfo(path).LinkTarget is null)
                yield return (Path.GetRelativePath(_joiner.Dir, path), System.IO.File.ReadAllBytes(path));
        foreach (var path in extraFiles.Where(System.IO.File.Exists))
            yield return (Path.GetFileName(path), System.IO.File.ReadAllBytes(path));
        foreach (var output in _outputs)
            yield return output;
    }

    private static void AssertNowhere(string shape, string secretName, byte[] secret, IEnumerable<(string Place, byte[] Content)> places)
    {
        foreach (var (place, content) in places)
            foreach (var (encoding, needle) in Encodings(secret))
                Assert.False(content.AsSpan().IndexOf(needle) >= 0, $"{shape}: {secretName} found in {place} as {encoding}");
    }

    private static Slot OwnSlot(FleetMachine m)
    {
        var id = Convert.FromBase64String(m.Config.KeyringSlotId!);
        return m.Keyring.Slots.Single(s => s.SlotId.AsSpan().SequenceEqual(id));
    }

    // ------------------------------------------------------------------ P1, the invariant

    public static TheoryData<Shape> AllShapes => [.. Enum.GetValues<Shape>()];

    /// <summary>
    /// The generated test: every shape on fresh machines, counted, so a shape list that went empty can't pass vacuously.
    /// </summary>
    [Fact]
    public void P1_ThePendingKey_IsNeverAnywhereInTheClear()
    {
        Dictionary<Shape, int> runs = [];
        foreach (var s in Enum.GetValues<Shape>())
        {
            using var run = new PendingSlotKeyCustodyTests();
            run.P1For(s);
            runs[s] = runs.GetValueOrDefault(s) + 1;
        }
        Assert.All(Enum.GetValues<Shape>(), s => Assert.True(runs.GetValueOrDefault(s) >= 1, $"{s} never ran"));
    }

    private void P1For(Shape s)
    {
        var shape = s.ToString();
        var (request1, request2, approve) = (File("request1.json"), File("request2.json"), File("approve.json"));

        var first = Request(s, request1);
        Assert.True(first.Exit == 0, first.Err);
        Keep("request 1", first);
        var k1 = PendingKey(s, _joiner.Config);
        var second = Request(s, request2, "yes\n");
        Assert.True(second.Exit == 0, second.Err);
        Keep("request 2", second);
        Assert.NotEmpty(_joiner.Backups);
        var pending = _joiner.Config;
        var kek2 = RecoverKek(s, pending, HasPassword(s) ? Password : null);
        var k2 = Unseal(pending, kek2);

        AssertNowhere(shape, "K1", k1, Places(request1, request2));
        AssertNowhere(shape, "K2", k2, Places(request1, request2));
        if (HasPassword(s))
        {
            byte[]? withoutPassword = null;
            try
            {
                withoutPassword = RecoverKek(s, pending, password: null);
            }
            catch (TswapException)
            {
                // The device refuses the password-free unlock: that is a failure to open too.
            }
            if (withoutPassword is not null)
                Assert.Throws<TswapException>(() => Unseal(pending, withoutPassword));
        }

        var approved = Approve(request2, approve);
        Assert.True(approved.Exit == 0, approved.Err);
        Keep("approve", approved);
        AssertNowhere(shape, "K1", k1, Places(request1, request2, approve));
        AssertNowhere(shape, "K2", k2, Places(request1, request2, approve));
        AssertNowhere(shape, "K_v", _vaultKey, Places(request1, request2, approve));

        var accepted = Accept(s, approve);
        Assert.True(accepted.Exit == 0, accepted.Err);
        Keep("accept", accepted);
        AssertNowhere(shape, "K1", k1, Places(request1, request2, approve));
        AssertNowhere(shape, "K2", k2, Places(request1, request2, approve));
        AssertNowhere(shape, "K_v", _vaultKey, Places(request1, request2, approve));

        var own = OwnSlot(_joiner);
        var keyring = _joiner.Keyring;
        var (vaultKey, slotPrivateKey) = SlotSecretPayload.Decode(
            SlotPayloadWrap.Unwrap(own.Wrapped, kek2, keyring.FormatVersion, keyring.VaultId, keyring.K, own.SlotId));
        Assert.True(slotPrivateKey.AsSpan().SequenceEqual(k2), $"{shape}: the finished slot's private key is not the pending one");
        Assert.True(vaultKey.AsSpan().SequenceEqual(_vaultKey), $"{shape}: the finished slot doesn't hold the vault key");
        foreach (var member in new[] { "PendingSlotSealedKey", "PendingSlotPrivateKey", "PendingRequestCreatedAt", "PendingRequestValidForSeconds" })
            Assert.False(_joiner.ConfigText.Contains(member, StringComparison.Ordinal), $"{shape}: config.json still has {member}");
        AssertNowhere(shape, "K2", k2, [("accept stdout", Encoding.UTF8.GetBytes(accepted.Out)), ("accept stderr", Encoding.UTF8.GetBytes(accepted.Err))]);
    }

    /// <summary>The second, smaller generated case: the YubiKey shapes through a batch <c>slot enrol</c>.</summary>
    [Fact]
    public void P1_ThroughSlotEnrol_ThePendingKeyIsNeverAnywhereInTheClear()
    {
        Shape[] shapes = [Shape.YubiKeyTouch, Shape.YubiKeyNoTouch, Shape.YubiKeyPassword];
        Dictionary<Shape, int> runs = [];
        foreach (var s in shapes)
        {
            using var run = new PendingSlotKeyCustodyTests();
            run.P1EnrolFor(s);
            runs[s] = runs.GetValueOrDefault(s) + 1;
        }
        Assert.All(shapes, s => Assert.True(runs.GetValueOrDefault(s) >= 1, $"{s} never ran"));
    }

    private void P1EnrolFor(Shape s)
    {
        var shape = $"enrol {s}";
        GiveTheJoiner(s);
        var ssh = new LoopbackSshTransport(_approver, "sudo", "-n", "tswap");
        _joiner.Ssh = ssh;
        string[] flags = HasPassword(s) ? ["--password", "--vault-dir", _approver.VaultDir!] : [];
        var stdin = HasPassword(s) ? Password + "\n" : "";

        ssh.Override = rest => rest is ["slot", "approve", ..] ? new TswapCli.Ssh.SshResult(1, []) : null;
        var failed = _joiner.Run(stdin, ["slot", "enrol", "--via", "admin@host", "--batch", .. flags]);
        Assert.NotEqual(0, failed.Exit);
        Keep("enrol 1", failed);
        ssh.Override = null;
        var pending = _joiner.Config;
        var kek = RecoverKek(s, pending, HasPassword(s) ? Password : null);
        var k = Unseal(pending, kek);
        var kept = Directory.GetFiles(Path.Combine(_joiner.Dir, "enrol"), "request.json", SearchOption.AllDirectories);
        Assert.Single(kept);
        AssertNowhere(shape, "K", k, Places(kept));

        var joined = _joiner.Run(stdin, ["slot", "enrol", "--via", "admin@host", "--batch", .. flags]);
        Assert.True(joined.Exit == 0, joined.Err + joined.Out);
        Keep("enrol 2", joined);
        AssertNowhere(shape, "K", k, Places());
        AssertNowhere(shape, "K_v", _vaultKey, Places());
        var own = OwnSlot(_joiner);
        var keyring = _joiner.Keyring;
        var (_, slotPrivateKey) = SlotSecretPayload.Decode(
            SlotPayloadWrap.Unwrap(own.Wrapped, kek, keyring.FormatVersion, keyring.VaultId, keyring.K, own.SlotId));
        Assert.True(slotPrivateKey.AsSpan().SequenceEqual(k), $"{shape}: the finished slot's private key is not the pending one");
    }

    // ------------------------------------------------------------------ P2, accept per shape

    /// <summary>What a refused accept must leave as it was: the config, the approve file, no vault folder.</summary>
    private (string Config, byte[] Approve) Before(string approve) => (_joiner.ConfigText, System.IO.File.ReadAllBytes(approve));

    private void AssertNothingWritten((string Config, byte[] Approve) before, string approve)
    {
        Assert.Equal(before.Config, _joiner.ConfigText);
        Assert.True(System.IO.File.ReadAllBytes(approve).AsSpan().SequenceEqual(before.Approve), "the approve file changed");
        Assert.False(Directory.Exists(Path.Combine(_joiner.Dir, "vault")));
    }

    /// <summary>A request (with <paramref name="requestPassword"/> where the shape has one) approved by the approver.</summary>
    private string RequestedAndApproved(Shape s, string requestPassword = Password)
    {
        var (request, approve) = (File("request.json"), File("approve.json"));
        var requested = Request(s, request, password: requestPassword);
        Assert.True(requested.Exit == 0, requested.Err);
        var approved = Approve(request, approve);
        Assert.True(approved.Exit == 0, approved.Err);
        return approve;
    }

    private void EditConfig(Action<JsonObject> edit)
    {
        var node = JsonNode.Parse(_joiner.ConfigText)!.AsObject();
        edit(node);
        System.IO.File.WriteAllText(_joiner.ConfigPath, node.ToJsonString());
    }

    private void FlipASealedByte() => EditConfig(o =>
    {
        var sealedKey = Convert.FromBase64String(o["PendingSlotSealedKey"]!.GetValue<string>());
        sealedKey[^1] ^= 1;
        o["PendingSlotSealedKey"] = Convert.ToBase64String(sealedKey);
    });

    [Theory]
    [MemberData(nameof(AllShapes))]
    public void P2a_TheRightPassword_Joins(Shape s)
    {
        var approve = RequestedAndApproved(s);

        var (exit, _, err) = Accept(s, approve);

        Assert.True(exit == 0, err);
        Assert.Equal(HasPassword(s), SlotPassword.Requires(OwnSlot(_joiner)));
    }

    [Fact]
    public void P2b_TpmPassword_AWrongPassword_IsRefusedAfterOneTpmTry()
    {
        var approve = RequestedAndApproved(Shape.TpmPassword);
        var before = Before(approve);
        List<string> calls = [];

        (int Exit, string Out, string Err) run;
        using (SimulatedHardwareService.ObserveCalls((backend, call) => calls.Add($"{backend}:{call}")))
            run = Accept(Shape.TpmPassword, approve, "not the password");

        Assert.NotEqual(0, run.Exit);
        Assert.Contains(SlotCommand.AcceptPendingPasswordText, run.Err);
        Assert.Single(calls, c => c == "Tpm:Unlock");
        AssertNothingWritten(before, approve);
    }

    private const string Repeat = "Repeat the vault password: ";

    /// <summary>#506: at a terminal a TPM slot's password is typed twice; a typo in either never reaches the TPM.</summary>
    [Theory]
    [InlineData("not the password", Password, false)]
    [InlineData(Password, "not the password", false)]
    [InlineData(Password, "", false)]
    [InlineData("half #", Password, true)]
    [InlineData(Password, "half #", true)]
    public void P2b_TpmPassword_TwoThatDiffer_AreRefusedBeforeTheTpm(string first, string second, bool halfACharacter)
    {
        var approve = RequestedAndApproved(Shape.TpmPassword);
        var before = Before(approve);
        // An attribute can't hold half a character: its text is stored as UTF-8.
        if (halfACharacter)
            (first, second) = (first.Replace('#', '\ud800'), second.Replace('#', '\ud800'));
        List<string> calls = [];
        var stretched = false;

        (int Exit, string Out, string Err) run;
        TswapCore.VaultPassword.VaultPasswordKdf.PasswordBytesObserver = _ => stretched = true;
        try
        {
            using (SimulatedHardwareService.ObserveCalls((backend, call) => calls.Add($"{backend}:{call}")))
                run = _joiner.RunOnTerminal($"{first}\n{second}\n", "slot", "accept", approve);
        }
        finally
        {
            TswapCore.VaultPassword.VaultPasswordKdf.PasswordBytesObserver = null;
        }

        Assert.NotEqual(0, run.Exit);
        Assert.Contains(Repeat, run.Err);
        Assert.Contains(halfACharacter ? TswapCore.VaultPassword.VaultPasswordKdf.LoneSurrogateText : TswapCli.VaultPasswordChoice.RepeatMismatchText, run.Err);
        Assert.False(stretched);
        Assert.DoesNotContain("Tpm:Unlock", calls);
        AssertNothingWritten(before, approve);

        // Nothing was used up: the same approve file is accepted with the right password.
        var (exit, _, err) = _joiner.RunOnTerminal($"{Password}\n{Password}\n", "slot", "accept", approve);
        Assert.True(exit == 0, err);
    }

    /// <summary>#506: hardware that counts no failures, and input that isn't typed, are asked once.</summary>
    [Theory]
    [InlineData(Shape.YubiKeyPassword, true)]
    [InlineData(Shape.SecureEnclavePassword, true)]
    [InlineData(Shape.TpmPassword, false)]
    public void P2b_WithoutALockoutOrATerminal_ThePasswordIsAskedOnce(Shape s, bool terminal)
    {
        var approve = RequestedAndApproved(s);
        string[] args = ["slot", "accept", approve];

        var (exit, _, err) = terminal ? _joiner.RunOnTerminal(Password + "\n", args) : _joiner.Run(Password + "\n", args);

        Assert.True(exit == 0, err);
        Assert.DoesNotContain(Repeat, err);
    }

    [Theory]
    [InlineData(Shape.YubiKeyPassword)]
    [InlineData(Shape.SecureEnclavePassword)]
    public void P2c_P2d_AWrongPassword_IsRefused(Shape s)
    {
        var approve = RequestedAndApproved(s);
        var before = Before(approve);

        var (exit, _, err) = Accept(s, approve, "not the password");

        Assert.NotEqual(0, exit);
        Assert.Contains(SlotCommand.AcceptPendingPasswordText, err);
        AssertNothingWritten(before, approve);
    }

    [Fact]
    public void P2e_ADifferentPasswordAtRequest_TheVaultsAtAccept_SaysBoth()
    {
        var approve = RequestedAndApproved(Shape.TpmPassword, OtherPassword);
        var before = Before(approve);

        var (exit, _, err) = Accept(Shape.TpmPassword, approve, Password);

        Assert.NotEqual(0, exit);
        Assert.Contains(SlotCommand.AcceptPendingPasswordText, err);
        Assert.Contains(SlotCommand.AcceptRequestPasswordDiffersText, err);
        AssertNothingWritten(before, approve);
    }

    [Fact]
    public void P2f_TheSameWrongPasswordAtRequestAndAccept_FailsTheVerifier()
    {
        var approve = RequestedAndApproved(Shape.TpmPassword, OtherPassword);
        var before = Before(approve);

        var (exit, _, err) = Accept(Shape.TpmPassword, approve, OtherPassword);

        Assert.NotEqual(0, exit);
        Assert.Contains(SlotCommand.AcceptRequestPasswordDiffersText, err);
        Assert.DoesNotContain(SlotCommand.AcceptPendingPasswordText, err);
        AssertNothingWritten(before, approve);
    }

    [Fact]
    public void P2g_ADamagedSeal_OnAYubiKeySlot_SaysTheKeyDoesntOpen()
    {
        var approve = RequestedAndApproved(Shape.YubiKeyTouch);
        FlipASealedByte();
        var before = Before(approve);

        var (exit, _, err) = Accept(Shape.YubiKeyTouch, approve);

        Assert.NotEqual(0, exit);
        Assert.Contains(SlotCommand.PendingKeyUnsealFailedText("tswap", "YubiKey"), err);
        AssertNothingWritten(before, approve);
    }

    public static TheoryData<string> CorruptedPendings =>
        ["sealed key 59 bytes", "sealed key not base64", "public key 31 bytes", "CreatedAt removed", "ValidForSeconds removed", "CreatedAt 0", "ValidForSeconds 2592001"];

    [Theory]
    [MemberData(nameof(CorruptedPendings))]
    public void P2h_ACorruptedPendingRequest_IsRefused(string corruption)
    {
        var approve = RequestedAndApproved(Shape.Tpm);
        EditConfig(o =>
        {
            switch (corruption)
            {
                case "sealed key 59 bytes":
                    o["PendingSlotSealedKey"] = Convert.ToBase64String(Convert.FromBase64String(o["PendingSlotSealedKey"]!.GetValue<string>())[..59]);
                    break;
                case "sealed key not base64": o["PendingSlotSealedKey"] = "not base64!!"; break;
                case "public key 31 bytes":
                    o["PendingSlotPublicKey"] = Convert.ToBase64String(Convert.FromBase64String(o["PendingSlotPublicKey"]!.GetValue<string>())[..31]);
                    break;
                case "CreatedAt removed": o.Remove("PendingRequestCreatedAt"); break;
                case "ValidForSeconds removed": o.Remove("PendingRequestValidForSeconds"); break;
                case "CreatedAt 0": o["PendingRequestCreatedAt"] = 0; break;
                default: o["PendingRequestValidForSeconds"] = 2_592_001; break;
            }
        });
        var before = Before(approve);

        var (exit, _, err) = Accept(Shape.Tpm, approve);

        Assert.NotEqual(0, exit);
        Assert.Contains(SlotCommand.PendingCorruptedText, err);
        AssertNothingWritten(before, approve);
    }

    [Fact]
    public void P2i_AKeySealedForAnotherSlotId_DoesntOpen()
    {
        var approve = RequestedAndApproved(Shape.Tpm);
        var pending = _joiner.Config;
        var kek = RecoverKek(Shape.Tpm, pending, null);
        var key = Unseal(pending, kek);
        var other = PendingSlotKeySeal.Seal(key, kek, RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize),
            Convert.FromBase64String(pending.PendingSlotPublicKey!), PendingTimes(pending));
        EditConfig(o => o["PendingSlotSealedKey"] = Convert.ToBase64String(other));
        var before = Before(approve);

        var (exit, _, err) = Accept(Shape.Tpm, approve);

        Assert.NotEqual(0, exit);
        Assert.Contains(SlotCommand.PendingKeyUnsealFailedText("tswap", "TPM"), err);
        AssertNothingWritten(before, approve);
    }

    [Fact]
    public void P2j_AnEditedPendingCreatedAt_DoesntOpenTheSeal()
    {
        var approve = RequestedAndApproved(Shape.Tpm);
        EditConfig(o => o["PendingRequestCreatedAt"] = o["PendingRequestCreatedAt"]!.GetValue<long>() + 1);
        var before = Before(approve);

        var (exit, _, err) = Accept(Shape.Tpm, approve);

        Assert.NotEqual(0, exit);
        Assert.Contains(SlotCommand.PendingKeyUnsealFailedText("tswap", "TPM"), err);
        AssertNothingWritten(before, approve);
    }

    [Theory]
    [InlineData(Shape.TpmPassword, "TPM")]
    [InlineData(Shape.SecureEnclavePassword, "Secure Enclave")]
    public void P2k_ADamagedSeal_OnADevicePasswordSlot_SaysTheKeyDoesntOpen(Shape s, string hardware)
    {
        var approve = RequestedAndApproved(s);
        FlipASealedByte();
        var before = Before(approve);

        var (exit, _, err) = Accept(s, approve);

        Assert.NotEqual(0, exit);
        Assert.Contains(SlotCommand.PendingKeyUnsealFailedText("tswap", hardware), err);
        Assert.DoesNotContain(SlotCommand.AcceptPendingPasswordText, err);
        AssertNothingWritten(before, approve);
    }

    // Pinned deliberately: on a YubiKey password slot the password is part of the KDF, so a damaged seal and a wrong
    // password can't be told apart.
    [Fact]
    public void P2l_ADamagedSeal_OnAYubiKeyPasswordSlot_SaysThePassword()
    {
        var approve = RequestedAndApproved(Shape.YubiKeyPassword);
        FlipASealedByte();
        var before = Before(approve);

        var (exit, _, err) = Accept(Shape.YubiKeyPassword, approve);

        Assert.NotEqual(0, exit);
        Assert.Contains(SlotCommand.AcceptPendingPasswordText, err);
        AssertNothingWritten(before, approve);
    }

    // ------------------------------------------------------------------ Z, zeroing

    private sealed record Released(string What, bool Zero);

    /// <summary>Runs <paramref name="run"/> with both observers on; returns the command releases and the seal's count.</summary>
    private (List<Released> Releases, List<bool> SealKeys) Observe(Action run)
    {
        List<Released> releases = [];
        List<bool> sealKeys = [];
        _joiner.AcceptSeams = new AcceptFileSeams
        {
            AfterSecretReleased = (what, buffer) => releases.Add(new Released(what, buffer.All(b => b == 0))),
        };
        using (PendingSlotKeySeal.ObserveReleasedSecrets(key => sealKeys.Add(key.All(b => b == 0))))
            run();
        _joiner.AcceptSeams = null;
        return (releases, sealKeys);
    }

    public static TheoryData<string> ZeroingPaths =>
    [
        "a joining accept", "a wrong TPM password", "an unseal failure", "a verifier refusal", "an authentication failure",
        "a successful request", "a request with no YubiKey", "a password request without a vault-password file",
    ];

    [Theory]
    [MemberData(nameof(ZeroingPaths))]
    public void Z_EverySecretMade_IsReleasedZeroedOnce(string path)
    {
        string[] expected;
        int seals;
        (List<Released> Releases, List<bool> SealKeys) seen;
        switch (path)
        {
            case "a joining accept":
            {
                var approve = RequestedAndApproved(Shape.Tpm);
                seen = Observe(() => Assert.Equal(0, Accept(Shape.Tpm, approve).Exit));
                (expected, seals) = (["kek-slot", "pending-private-key", "vault-key"], 1);
                break;
            }
            case "a wrong TPM password":
            {
                var approve = RequestedAndApproved(Shape.TpmPassword);
                seen = Observe(() => Assert.NotEqual(0, Accept(Shape.TpmPassword, approve, "not the password").Exit));
                (expected, seals) = ([], 0);
                break;
            }
            case "an unseal failure":
            {
                var approve = RequestedAndApproved(Shape.YubiKeyTouch);
                FlipASealedByte();
                seen = Observe(() => Assert.NotEqual(0, Accept(Shape.YubiKeyTouch, approve).Exit));
                (expected, seals) = (["kek-slot"], 1);
                break;
            }
            case "a verifier refusal":
            {
                var approve = RequestedAndApproved(Shape.TpmPassword, OtherPassword);
                seen = Observe(() => Assert.NotEqual(0, Accept(Shape.TpmPassword, approve, OtherPassword).Exit));
                (expected, seals) = (["kek-slot", "pending-private-key", "vault-key"], 1);
                break;
            }
            case "an authentication failure":
            {
                var approve = RequestedAndApproved(Shape.Tpm);
                var node = JsonNode.Parse(System.IO.File.ReadAllText(approve))!.AsObject();
                node["ValidForSeconds"] = 2_592_000;
                System.IO.File.WriteAllText(approve, node.ToJsonString());
                seen = Observe(() => Assert.NotEqual(0, Accept(Shape.Tpm, approve).Exit));
                (expected, seals) = (["kek-slot", "pending-private-key"], 1);
                break;
            }
            case "a successful request":
                seen = Observe(() => Assert.Equal(0, Request(Shape.Tpm, File("request.json")).Exit));
                (expected, seals) = (["kek-slot", "pending-private-key"], 1);
                break;
            case "a request with no YubiKey":
                _joiner.Keys.PluggedIn = [];
                seen = Observe(() => Assert.NotEqual(0, Request(Shape.YubiKeyTouch, File("request.json")).Exit));
                (expected, seals) = (["pending-private-key"], 0);
                break;
            default:
            {
                using var plain = new FleetMachine("custody-plain") { Tpm = RandomNumberGenerator.GetBytes(32), Time = _clock };
                plain.Ok("", "init", "--tpm", "--no-password", "--no-recovery");
                _joiner.Tpm = RandomNumberGenerator.GetBytes(32);
                seen = Observe(() => Assert.NotEqual(0, _joiner.Run(Password + "\n",
                    "slot", "request", "--tpm", "--password", "--vault-dir", plain.VaultDir!, File("request.json")).Exit));
                (expected, seals) = (["pending-private-key"], 0);
                break;
            }
        }

        AssertReleased(path, seen, expected, seals);
    }

    private static void AssertReleased(string path, (List<Released> Releases, List<bool> SealKeys) seen, string[] expected, int seals)
    {
        Assert.Equal(expected.Order(), seen.Releases.Select(r => r.What).Order());
        Assert.All(seen.Releases, r => Assert.True(r.Zero, $"{path}: {r.What} was not zeroed"));
        Assert.Equal(seals, seen.SealKeys.Count);
        Assert.All(seen.SealKeys, zero => Assert.True(zero, $"{path}: the seal's derived key was not zeroed"));
    }

    // A save failure: the config folder can't be written (Unix modes; no tswap seam sits on SaveConfig).
    [UnixNonRootFact]
    public void Z_ASaveFailure_ReleasesEverySecret_AtAcceptAndAtRequest()
    {
        var approve = RequestedAndApproved(Shape.Tpm);
        System.IO.File.SetUnixFileMode(_joiner.Dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            var accept = Observe(() => Assert.NotEqual(0, Accept(Shape.Tpm, approve).Exit));
            AssertReleased("a failed accept save", accept, ["kek-slot", "pending-private-key", "vault-key"], 1);
        }
        finally
        {
            System.IO.File.SetUnixFileMode(_joiner.Dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        using var other = new FleetMachine("custody-readonly") { Tpm = RandomNumberGenerator.GetBytes(32), Time = _clock };
        System.IO.File.SetUnixFileMode(other.Dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            List<Released> releases = [];
            List<bool> sealKeys = [];
            other.AcceptSeams = new AcceptFileSeams { AfterSecretReleased = (what, buffer) => releases.Add(new Released(what, buffer.All(b => b == 0))) };
            using (PendingSlotKeySeal.ObserveReleasedSecrets(key => sealKeys.Add(key.All(b => b == 0))))
                Assert.NotEqual(0, other.Run("", "slot", "request", "--tpm", File("request-readonly.json")).Exit);
            AssertReleased("a failed request save", (releases, sealKeys), ["kek-slot", "pending-private-key"], 1);
        }
        finally
        {
            System.IO.File.SetUnixFileMode(other.Dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }
}
