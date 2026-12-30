using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using TswapCore.Vault.Interop;
using TswapCore.VaultPassword;
using Xunit;
using static TswapTests.PasswordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// Brief T17 task 8, unit level: every tpm2-tools call goes through the process seam
/// (<see cref="Tpm2ToolsInterop.UseRunner"/>, flow-local), so the argv, the auth's form and the memfd's life
/// are pinned without a TPM. <see cref="FakeTpm2Tools"/> plays the TPM: it keeps the sealed object's auth and
/// refuses a different one with the code tpm2-tools prints for <c>TPM_RC_AUTH_FAIL</c>. The swtpm counterpart
/// is <see cref="LinuxTpmPasswordTests"/>.
///
/// <para><b>The auth's form</b> (the controller's ruling, from swtpm): tpm2-tools 5.7 reads <c>file:</c> content
/// as a password string and cuts it at the first NUL, so raw stretched bytes would be truncated (a leading
/// 0x00 sealed with an empty auth). Every auth tswap hands tpm2-tools is <c>hex:</c> + 64 lowercase hex.</para>
/// </summary>
[SupportedOSPlatform("linux")]
public class Tpm2ArgvTests
{
    private static StretchedPassword Password(byte first = 0x00) =>
        // A leading zero byte: the case raw bytes would have truncated to an empty auth.
        StretchedPassword.FromBytes(Enumerable.Range(0, 32).Select(i => i == 0 ? first : (byte)(0xA0 + i)).ToArray());

    private static string ExpectedAuthText(StretchedPassword p) => "hex:" + Convert.ToHexString(Bytes(p)).ToLowerInvariant();

    [LinuxFact]
    public void PasswordSlot_Argv_HoldsNoSecret()
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        using var password = Password();
        var key = RandomNumberGenerator.GetBytes(32);

        var package = Tpm2ToolsInterop.Seal(key, password);
        var recovered = Tpm2ToolsInterop.Unseal(package, eccPrimary: true, password);

        Assert.Equal(key, recovered);
        var secret = Bytes(password);
        var forms = new[]
        {
            Convert.ToHexString(secret), Convert.ToHexString(secret).ToLowerInvariant(), Convert.ToBase64String(secret),
            Encoding.Latin1.GetString(secret[1..]), Encoding.UTF8.GetString(secret[1..]),
        };
        var argv = tpm.Calls.SelectMany(c => c.Args).ToList();
        Assert.NotEmpty(argv);
        foreach (var arg in argv)
            Assert.DoesNotContain(forms, f => arg.Contains(f, StringComparison.Ordinal));
        var authArgs = tpm.Calls.SelectMany(c => c.Args.Zip(c.Args.Skip(1)).Where(p => p.First == "-p").Select(p => p.Second)).ToList();
        Assert.Equal(2, authArgs.Count);
        Assert.All(authArgs, a => Assert.Matches(@"^(file:/proc/self/fd/\d+|session:/proc/self/fd/\d+\+file:-)$", a));
        var create = Assert.Single(tpm.Calls, c => c.Command == "tpm2_create");
        Assert.Matches(@"^file:/proc/self/fd/\d+$", create.Args[create.Args.IndexOf("-p") + 1]);
        Assert.Equal("fixedtpm|fixedparent|userwithauth", create.Args[create.Args.IndexOf("-a") + 1]);
        var unseal = Assert.Single(tpm.Calls, c => c.Command == "tpm2_unseal");
        Assert.Matches(@"^session:/proc/self/fd/\d+\+file:-$", unseal.Args[unseal.Args.IndexOf("-p") + 1]);
        var load = Assert.Single(tpm.Calls, c => c.Command == "tpm2_load");
        Assert.DoesNotContain("-p", load.Args); // tpm2_load takes no auth
    }

    [LinuxFact]
    public void AuthContent_IsHexPrefixed64LowercaseHex_InTheMemfdAndOnStdin()
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        using var password = Password();

        var package = Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password);
        Tpm2ToolsInterop.Unseal(package, eccPrimary: true, password);

        var expected = ExpectedAuthText(password);
        Assert.Matches("^hex:[0-9a-f]{64}$", expected);
        Assert.Equal(expected, tpm.CreateAuthTexts.Single());
        Assert.Equal(expected, Encoding.ASCII.GetString(tpm.Calls.Single(c => c.Command == "tpm2_unseal").Stdin!));
    }

    [LinuxFact]
    public void AuthPath_IsAMemfd_NotAFile()
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        using var password = Password();

        Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password);

        // Read by the fake while tpm2_create "ran": the descriptor's target, as the child would see it.
        Assert.StartsWith("/memfd:", tpm.CreateAuthLinkTarget);
    }

    [LinuxFact]
    public void Memfd_IsClosedAfterTheChildStarted()
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        using var password = Password();

        Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password);

        Assert.True(tpm.MemfdOpenAtStart);          // open while the child starts
        Assert.False(tpm.MemfdOpenAfterStarted);    // closed by the started callback, before the child's output is read
        Assert.False(IsOurMemfd(tpm.CreateAuthFd)); // and not open afterwards
    }

    [LinuxFact]
    public void Memfd_IsClosedAfterAFailedStart()
    {
        var tpm = new FakeTpm2Tools { FailToStart = "tpm2_create" };
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        using var password = Password();

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password));

        Assert.Contains("tpm2-tools does not appear to be installed", ex.Message);
        Assert.NotNull(tpm.CreateAuthFd);
        Assert.False(IsOurMemfd(tpm.CreateAuthFd));
    }

    [LinuxFact]
    public void UnsealStdin_IsZeroedAfterTheCall()
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        using var password = Password();
        var package = Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password);

        Tpm2ToolsInterop.Unseal(package, eccPrimary: true, password);

        var stdin = tpm.StdinBuffers.Single(b => b.Command == "tpm2_unseal").Buffer; // the interop's own array
        Assert.Equal(68, stdin.Length);
        Assert.All(stdin, b => Assert.Equal(0, b));
    }

    /// <summary>Issue #261: the pinned ECC P-256 storage primary template, as tpm2-tools' options.</summary>
    private const string EccPrimary =
        "tpm2_createprimary -C o -G ecc256:null:aes128cfb -g sha256 -a fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt -c <tmp>/primary.ctx";

    /// <summary>Issue #261: the pinned RSA-2048 template, what v0.2.0's <c>-G rsa2048</c> gave (checked on swtpm by <see cref="LinuxTpmEccPrimaryTests"/>).</summary>
    private const string RsaPrimary =
        "tpm2_createprimary -C o -G rsa2048:null:aes128cfb -g sha256 -a fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt -c <tmp>/primary.ctx";

    [LinuxFact]
    public void PasswordFreeSlot_Argv_EccPrimary_FlushBeforeEachStep()
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        var key = RandomNumberGenerator.GetBytes(32);

        var package = Tpm2ToolsInterop.Seal(key);
        var recovered = Tpm2ToolsInterop.Unseal(package, eccPrimary: true);

        Assert.Equal(key, recovered);
        Assert.Equal(
        [
            "tpm2_getcap properties-fixed",
            "tpm2_flushcontext -t",
            EccPrimary,
            "tpm2_flushcontext -t",
            "tpm2_startauthsession --hmac-session -c <tmp>/primary.ctx -S <fd>",
            "tpm2_sessionconfig <fd>",
            "tpm2_flushcontext -t",
            "tpm2_create -C <tmp>/primary.ctx -P session:<fd> -u <tmp>/seal.pub -r <tmp>/seal.priv -i -",
            "tpm2_flushcontext <fd>",
            "tpm2_getcap properties-fixed",
            "tpm2_flushcontext -t",
            EccPrimary,
            "tpm2_flushcontext -t",
            "tpm2_load -C <tmp>/primary.ctx -u <tmp>/seal.pub -r <tmp>/seal.priv -c <tmp>/loaded.ctx",
            "tpm2_flushcontext -t",
            "tpm2_startauthsession --hmac-session -c <tmp>/primary.ctx -S <fd>",
            "tpm2_sessionconfig <fd>",
            "tpm2_flushcontext -t",
            "tpm2_unseal -c <tmp>/loaded.ctx -p session:<fd>",
            "tpm2_flushcontext <fd>",
        ], tpm.Calls.Select(c => c.Normalised).ToList());
        Assert.Equal(key, tpm.Calls.Single(c => c.Command == "tpm2_create").Stdin);
        Assert.Null(tpm.Calls.Single(c => c.Command == "tpm2_unseal").Stdin);
    }

    [LinuxFact]
    public void RsaUnseal_Argv_PinnedRsaTemplate_FlushBeforeEachStep()
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        var key = RandomNumberGenerator.GetBytes(32);
        var package = Tpm2ToolsInterop.Seal(key);
        tpm.Calls.Clear();

        var recovered = Tpm2ToolsInterop.Unseal(package, eccPrimary: false);

        Assert.Equal(key, recovered); // the fake has no primaries: only the argv is under test here
        Assert.Equal(
        [
            "tpm2_getcap properties-fixed",
            "tpm2_flushcontext -t",
            RsaPrimary,
            "tpm2_flushcontext -t",
            "tpm2_load -C <tmp>/primary.ctx -u <tmp>/seal.pub -r <tmp>/seal.priv -c <tmp>/loaded.ctx",
            "tpm2_flushcontext -t",
            "tpm2_startauthsession --hmac-session -c <tmp>/primary.ctx -S <fd>",
            "tpm2_sessionconfig <fd>",
            "tpm2_flushcontext -t",
            "tpm2_unseal -c <tmp>/loaded.ctx -p session:<fd>",
            "tpm2_flushcontext <fd>",
        ], tpm.Calls.Select(c => c.Normalised).ToList());
    }

    [LinuxTheory]
    [InlineData(true)]
    [InlineData(false)]
    public void PasswordSlot_Argv_SealsUnderEcc_UnsealsUnderTheFlaggedPrimary(bool eccPrimary)
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        using var password = Password();
        var package = Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password);

        Tpm2ToolsInterop.Unseal(package, eccPrimary, password);

        var primaries = tpm.Calls.Where(c => c.Command == "tpm2_createprimary").Select(c => c.Normalised).ToList();
        Assert.Equal([EccPrimary, eccPrimary ? EccPrimary : RsaPrimary], primaries);
    }

    [LinuxFact]
    public void WrongPassword_OneUnseal_Ruling18Text()
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        using var right = Password();
        using var wrong = Password(0x01);
        var package = Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), right);

        var ex = Assert.Throws<VaultPasswordRefusedException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true, wrong));

        Assert.Equal(VaultPasswordMessages.WrongPasswordTpm, ex.Message);
        Assert.Equal(VaultPasswordRefusal.WrongPassword, ex.Reason);
        Assert.Single(tpm.Calls, c => c.Command == "tpm2_unseal");
    }

    [LinuxFact]
    public void Lockout_Ruling18Text()
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        using var password = Password();
        var package = Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password);
        tpm.InLockout = true;

        var ex = Assert.Throws<VaultPasswordRefusedException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true, password));

        Assert.Equal(VaultPasswordMessages.TpmLockoutLinux, ex.Message);
        Assert.Equal(VaultPasswordRefusal.Lockout, ex.Reason);
    }

    [LinuxFact]
    public void LegacyUnseal_AuthFail_SaysStrippedHeader()
    {
        // Ruling 3: a password object whose TSTP header was removed is unsealed without an auth; the TPM
        // answers TPM_RC_AUTH_FAIL, which is the stripped-header case, not "different machine".
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        using var password = Password();
        var package = Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password);

        var ex = Assert.Throws<VaultPasswordRefusedException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true));

        Assert.Equal(VaultPasswordMessages.StrippedHeader, ex.Message);
        Assert.Equal(VaultPasswordRefusal.StrippedHeader, ex.Reason);
    }

    [LinuxTheory]
    [InlineData(1, 0x01)]
    [InlineData(2, 0x01)]
    [InlineData(1, 0x03)]
    public void UnsplitTstpBlob_SaysNewerTswap(byte version, byte flags)
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        var tstp = TpmSlotBlob.Wrap([5, 0, 0, 0, 1, 2, 3, 4, 5, 6], TpmSlotBlob.Password);
        tstp[4] = version;
        tstp[5] = flags;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Unseal(tstp, eccPrimary: false));

        Assert.Equal(VaultPasswordMessages.LegacyParserNeedsNewerTswap(version), ex.Message);
        Assert.Empty(tpm.Calls); // refused before tpm2-tools is touched
    }

    /// <summary>
    /// Issue #261: an unsplit <c>TSTP</c> blob without the password bit (an ECC slot's <c>0x02</c>) gets the plain "needs
    /// a newer tswap" text, the one v0.2.0 says for it, and never claims the slot needs the vault password.
    /// </summary>
    [LinuxTheory]
    [InlineData(1, 0x02)]
    [InlineData(2, 0x02)]
    public void UnsplitTstpBlob_WithoutThePasswordBit_DoesNotClaimThePassword(byte version, byte flags)
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        var tstp = TpmSlotBlob.Wrap([5, 0, 0, 0, 1, 2, 3, 4, 5, 6], TpmSlotBlob.EccPrimary);
        tstp[4] = version;
        tstp[5] = flags;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Unseal(tstp, eccPrimary: true));

        Assert.Equal(SlotPassword.NeedsNewerTswapText(version), ex.Message);
        Assert.Empty(tpm.Calls); // refused before tpm2-tools is touched
    }

    [LinuxTheory]
    [InlineData("TPM2_PT_PERMANENT:\n  ownerAuthSet:              0\n  endorsementAuthSet:        0\n  lockoutAuthSet:            0\n", 0, true)]
    [InlineData("TPM2_PT_PERMANENT:\n  ownerAuthSet:              0\n  lockoutAuthSet:            1\n", 0, false)]
    [InlineData("garbage", 0, null)]
    [InlineData("  lockoutAuthSet:            0\n", 1, null)]
    public void LockoutProbe_ParsesTheFlag_SilentOnFailure(string stdout, int exit, bool? expected)
    {
        List<string> calls = [];
        using var _ = Tpm2ToolsInterop.UseRunner((command, args, stdin, started) =>
        {
            calls.Add($"{command} {string.Join(' ', args)}");
            started?.Invoke();
            return new TpmToolRun(exit, Encoding.UTF8.GetBytes(stdout), exit == 0 ? "" : "ERROR");
        });

        Assert.Equal(expected, TpmLockoutProbe.IsLockoutAuthEmpty());
        Assert.Equal(["tpm2_getcap properties-variable"], calls);
    }

    [LinuxFact]
    public void LockoutProbe_NoTpm2Tools_IsNull()
    {
        using var _ = Tpm2ToolsInterop.UseRunner((_, _, _, _) => throw new TswapException("Could not run 'tpm2_getcap'"));

        Assert.Null(TpmLockoutProbe.IsLockoutAuthEmpty());
    }

    [LinuxFact]
    public void Service_PasswordSlot_RoundTrips_ProviderCalledOnce()
    {
        var tpm = new FakeTpm2Tools();
        using var _ = Tpm2ToolsInterop.UseRunner(tpm.Run);
        using var password = Password();
        IHardwareEnrolmentService enrolment = new LinuxTpmHardwareService();
        var (kek, hwBlob) = enrolment.Enrol(password);
        var config = new Config([], "", TestTime.Fixed, Backend: HardwareBackend.Tpm, TpmSealedKey: Convert.ToBase64String(hwBlob));
        var provided = 0;

        var recovered = new LinuxTpmHardwareService().Unlock(config, _ => 0, () => { provided++; return password.Clone(); });

        Assert.True(TpmSlotBlob.HasHeader(hwBlob));
        Assert.Equal(kek, recovered);
        Assert.Equal(1, provided);
    }

    private const string SessionHandleLine = "Session-Handle: 0x02000000\n";

    /// <summary>
    /// Brief T76 (#501): tswap sends the key or the password through a session only when <c>tpm2_sessionconfig</c>'s
    /// <c>Session-Attributes:</c> line, read exactly, names both <c>decrypt</c> and <c>encrypt</c>.
    /// </summary>
    [LinuxTheory]
    [InlineData(SessionHandleLine + "Session-Attributes: continuesession|decrypt|encrypt\n", true)]
    [InlineData(SessionHandleLine + "Session-Attributes: decrypt|encrypt\n", true)]
    [InlineData(SessionHandleLine + "Session-Attributes: continuesession|decrypt\n", false)]
    [InlineData(SessionHandleLine + "Session-Attributes: continuesession|encrypt\n", false)]
    [InlineData(SessionHandleLine + "Session-Attributes: \n", false)]
    [InlineData(SessionHandleLine, false)]
    [InlineData(SessionHandleLine + "Session-Attributes: decrypt|encrypt\nSession-Attributes: decrypt|encrypt\n", false)]
    [InlineData(SessionHandleLine + "Session-Attributes: continuesession|decryptx|encrypt\n", false)]
    [InlineData(SessionHandleLine + "Session-Attributes: continuesession||decrypt|encrypt\n", false)]
    [InlineData(SessionHandleLine + "Session-Attributes: decrypt|encrypt|encrypt\n", false)]
    [InlineData(SessionHandleLine + "session-attributes: decrypt|encrypt\n", false)]
    [InlineData(SessionHandleLine + "Session-Attributes: decrypt|encrypt\nsession-attributes: audit\n", true)]
    [InlineData(SessionHandleLine + "Session-Attributes:  decrypt|encrypt\n", false)]
    [InlineData(SessionHandleLine + "Session-Attributes: decrypt|encrypt trailing\n", false)]
    [InlineData(SessionHandleLine + "Session-Attributes: continuesession|decrypt|encrypt\r\n", true)]
    [InlineData(SessionHandleLine + "Session-Attributes: continuesession|decrypt|encrypt\r\r\n", false)]
    [InlineData("", false)]
    public void SessionEncrypts_ReadsTheAttributesLineExactly(string stdout, bool expected) =>
        Assert.Equal(expected, Tpm2ToolsInterop.SessionEncrypts(stdout));

    /// <summary>
    /// Brief T76: tpm2-tss logs plaintext parameters, the session key and the salt at debug level, so no tpm2-tools
    /// child inherits <c>TSS2_LOG</c> or <c>TSS2_LOGFILE</c>. No child is started here: only the start info is built.
    /// </summary>
    [LinuxFact]
    public void StartInfo_DropsTss2Logging()
    {
        const string other = "TSWAP_T76_STARTINFO_PROBE";
        string?[] saved = [Environment.GetEnvironmentVariable("TSS2_LOG"), Environment.GetEnvironmentVariable("TSS2_LOGFILE"),
            Environment.GetEnvironmentVariable(other)];
        try
        {
            Environment.SetEnvironmentVariable("TSS2_LOG", "all+debug");
            Environment.SetEnvironmentVariable("TSS2_LOGFILE", "/dev/null");
            Environment.SetEnvironmentVariable(other, "kept");

            var psi = Tpm2ToolsInterop.StartInfo("tpm2_unseal", ["-c", "x"], redirectStdin: true);

            Assert.False(psi.Environment.ContainsKey("TSS2_LOG"));
            Assert.False(psi.Environment.ContainsKey("TSS2_LOGFILE"));
            Assert.Equal("kept", psi.Environment[other]);
            Assert.Equal("tpm2_unseal", psi.FileName);
            Assert.Equal(["-c", "x"], psi.ArgumentList);
            Assert.True(psi.RedirectStandardInput);
        }
        finally
        {
            Environment.SetEnvironmentVariable("TSS2_LOG", saved[0]);
            Environment.SetEnvironmentVariable("TSS2_LOGFILE", saved[1]);
            Environment.SetEnvironmentVariable(other, saved[2]);
        }
    }

    // ------------------------------------------------------------------ brief T76: the encrypted session

    private const string SessionMemfdPrefix = "/memfd:tswap-tpm-session";

    private const string StartFailedText =
        "TPM operation failed while starting an encrypted session with the TPM (tswap needs tpm2-tools 5.1 or later and never " +
        "falls back to an unencrypted session): ";

    private const string SessionSlotsText =
        "Could not start an encrypted session with the TPM: it has no free session slots. Sessions left by programs that were " +
        "killed are freed when the machine restarts. tpm2-tools reported: ";

    private const string CheckFailedText = "TPM operation failed while checking the encrypted TPM session: ";

    private const string NotEncryptingText =
        "The TPM session tswap started does not encrypt its parameters, so tswap will not send the key or the vault password to the TPM.";

    private const string ClosingFailedText = "TPM operation failed while closing the encrypted TPM session: ";

    private static string? Value(FakeTpm2Tools.Call call, string flag) =>
        call.Args.IndexOf(flag) is var i and >= 0 && i + 1 < call.Args.Count ? call.Args[i + 1] : null;

    private static List<string> Values(FakeTpm2Tools.Call call, string flag) =>
        call.Args.Zip(call.Args.Skip(1)).Where(p => p.First == flag).Select(p => p.Second).ToList();

    private static List<List<FakeTpm2Tools.Call>> Operations(IEnumerable<FakeTpm2Tools.Call> calls)
    {
        List<List<FakeTpm2Tools.Call>> operations = [];
        foreach (var call in calls)
        {
            if (call.Command == "tpm2_getcap" && call.Args is ["properties-fixed"])
                operations.Add([]);
            Assert.True(operations.Count > 0, "a tpm2-tools call before the first tpm2_getcap");
            operations[^1].Add(call);
        }
        return operations;
    }

    // The operation's kind, from its own calls only.
    private static string Kind(List<FakeTpm2Tools.Call> operation)
    {
        if (operation.FirstOrDefault(c => c.Command == "tpm2_create") is { } create)
            return create.Args.Contains("-p") ? "seal with password" : "seal";
        var unseal = Assert.Single(operation, c => c.Command == "tpm2_unseal");
        var primary = Assert.Single(operation, c => c.Command == "tpm2_createprimary");
        var template = Value(primary, "-G")!.StartsWith("ecc256", StringComparison.Ordinal) ? "ECC" : "RSA";
        return unseal.Stdin is null ? $"unseal {template}" : $"unseal {template} with password";
    }

    private static bool IsOpenSessionMemfd(string path)
    {
        try
        {
            var target = new FileInfo(path).LinkTarget;
            return target is not null && target.StartsWith(SessionMemfdPrefix, StringComparison.Ordinal);
        }
        catch (IOException)
        {
            return false;
        }
    }

    /// <summary>
    /// Brief T76 (#501), the invariant over every entry point: each tpm2_create and tpm2_unseal is authorised by a fresh
    /// salted, bound session that was checked first and flushed last, and nothing secret goes anywhere else.
    /// </summary>
    [LinuxFact]
    public void EverySecretCarryingCall_UsesAFreshEncryptingSession()
    {
        using var password = Password();
        var shapes = new (string Name, Action<FakeTpm2Tools> Run)[]
        {
            ("Seal(key)", _ => Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32))),
            ("Seal(key, pw)", _ => Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password)),
            ("Unseal(pkg, true)", _ => Tpm2ToolsInterop.Unseal(Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32)), eccPrimary: true)),
            ("Unseal(pkg, false)", _ => Tpm2ToolsInterop.Unseal(Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32)), eccPrimary: false)),
            ("Unseal(pkg, true, pw)", _ => Tpm2ToolsInterop.Unseal(Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password), eccPrimary: true, password)),
            ("Unseal(pkg, false, pw)", _ => Tpm2ToolsInterop.Unseal(Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password), eccPrimary: false, password)),
        };
        var counters = new Dictionary<string, (int Operations, int Checked, int Starts, int Flushes)>();
        // Every broken rule, as "<kind>: <rule>" only (never a value), so one run shows every kind a change breaks.
        SortedSet<string> broken = new(StringComparer.Ordinal);
        bool Rule(bool holds, string kind, string rule)
        {
            if (!holds)
                broken.Add($"{kind}: {rule}");
            return holds;
        }

        foreach (var (_, run) in shapes)
        {
            var tpm = new FakeTpm2Tools { RequireSession = false };
            using (Tpm2ToolsInterop.UseRunner(tpm.Run))
                run(tpm);

            foreach (var operation in Operations(tpm.Calls))
            {
                var kind = Kind(operation);
                var c = counters.GetValueOrDefault(kind);
                c.Operations++;
                c.Starts += operation.Count(x => x.Command == "tpm2_startauthsession");
                c.Flushes += operation.Count(x => x.Command == "tpm2_flushcontext" && x.Args is not ["-t"]);
                var primaryPath = Value(Assert.Single(operation, x => x.Command == "tpm2_createprimary"), "-c");
                var passwordKind = kind.EndsWith("with password", StringComparison.Ordinal);

                for (var u = 0; u < operation.Count; u++)
                {
                    var use = operation[u];
                    if (use.Command is not ("tpm2_create" or "tpm2_unseal"))
                        continue;
                    c.Checked++;

                    // I1: the authorisation is the session, and only the session.
                    var auths = Values(use, use.Command == "tpm2_create" ? "-P" : "-p");
                    if (!Rule(auths.Count == 1, kind, "I1"))
                        continue;
                    var auth = auths[0];
                    var expectedSuffix = use.Command == "tpm2_unseal" && passwordKind ? "+file:-" : "";
                    var sessionMatch = Regex.Match(auth, @"^session:(/proc/self/fd/\d+)" + Regex.Escape(expectedSuffix) + "$");
                    Rule(!use.Args.Contains("-S"), kind, "I1");
                    if (!Rule(sessionMatch.Success, kind, "I1"))
                        continue;
                    var session = sessionMatch.Groups[1].Value;

                    // I2: started once, earlier in this operation, salted and bound to this operation's primary.
                    var starts = Enumerable.Range(0, u).Where(i => operation[i].Command == "tpm2_startauthsession" && Value(operation[i], "-S") == session).ToList();
                    if (!Rule(starts.Count == 1, kind, "I2"))
                        continue;
                    var startIndex = starts[0];
                    Rule(operation[startIndex].Args.SequenceEqual(["--hmac-session", "-c", primaryPath!, "-S", session]), kind, "I2");

                    // I3: checked once between the start and the use.
                    Rule(operation.Skip(startIndex + 1).Take(u - startIndex - 1)
                        .Count(x => x.Command == "tpm2_sessionconfig" && x.Args.SequenceEqual([session])) == 1, kind, "I3");

                    // I4: flushed once after the use, as the operation's last call; nothing names it after that.
                    var flushes = Enumerable.Range(u + 1, operation.Count - u - 1)
                        .Where(i => operation[i].Command == "tpm2_flushcontext" && operation[i].Args.SequenceEqual([session])).ToList();
                    Rule(flushes.Count == 1 && flushes[0] == operation.Count - 1, kind, "I4");

                    // I6: a memfd named tswap-tpm-session while the start ran; not open in this process afterwards.
                    Rule(operation[startIndex].SessionLinkTarget?.StartsWith(SessionMemfdPrefix, StringComparison.Ordinal) == true, kind, "I6");
                    Rule(!IsOpenSessionMemfd(session), kind, "I6");
                }

                // I5: no other auth flag anywhere; stdin only where a secret is meant to go.
                foreach (var call in operation)
                {
                    if (call.Command is not ("tpm2_create" or "tpm2_unseal"))
                        Rule(!call.Args.Contains("-p") && !call.Args.Contains("-P"), kind, "I5");
                    if (call.Command == "tpm2_create")
                    {
                        Rule(call.Stdin is { Length: 32 }, kind, "I5");
                        var ownAuth = Values(call, "-p");
                        Rule(passwordKind
                            ? ownAuth.Count == 1 && Regex.IsMatch(ownAuth[0], @"^file:/proc/self/fd/\d+$")
                            : ownAuth.Count == 0, kind, "I5");
                    }
                    else if (call.Command == "tpm2_unseal")
                        Rule(passwordKind
                            ? call.Stdin is not null && Regex.IsMatch(Encoding.ASCII.GetString(call.Stdin), "^hex:[0-9a-f]{64}$")
                            : call.Stdin is null, kind, "I5");
                    else
                        Rule(call.Stdin is null, kind, "I5");
                }
                counters[kind] = c;
            }
        }

        string[] kinds = ["seal", "seal with password", "unseal ECC", "unseal RSA", "unseal ECC with password", "unseal RSA with password"];
        Assert.Equal(kinds.Order(StringComparer.Ordinal), counters.Keys.Order(StringComparer.Ordinal));
        foreach (var kind in kinds)
        {
            var c = counters[kind];
            Rule(c.Checked >= 1, kind, "floor: no call checked");
            Rule(c.Starts == c.Checked && c.Flushes == c.Checked, kind, "floor: starts, flushes and checked calls differ");
        }
        Assert.True(broken.Count == 0, "broken: " + string.Join("; ", broken));
    }

    private static (FakeTpm2Tools Tpm, IDisposable Scope) Fake()
    {
        var tpm = new FakeTpm2Tools();
        return (tpm, Tpm2ToolsInterop.UseRunner(tpm.Run));
    }

    // The session started in the calls under test: tpm2_flushcontext <S> ran exactly once, and its memfd is closed.
    private static void AssertSessionFlushedOnceAndClosed(FakeTpm2Tools tpm)
    {
        var start = Assert.Single(tpm.Calls, c => c.Command == "tpm2_startauthsession");
        var session = Value(start, "-S")!;
        Assert.Single(tpm.Calls, c => c.Command == "tpm2_flushcontext" && c.Args.SequenceEqual([session]));
        Assert.Equal("tpm2_flushcontext", tpm.Calls[^1].Command);
        Assert.False(IsOpenSessionMemfd(session));
    }

    private static void AssertNo(FakeTpm2Tools tpm, string command) => Assert.DoesNotContain(tpm.Calls, c => c.Command == command);

    // Seals with a password through the fake, then forgets the seal's calls, so the unseal's are the only ones left.
    private static byte[] SealedWithPassword(FakeTpm2Tools tpm, StretchedPassword password)
    {
        var package = Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password);
        tpm.Calls.Clear();
        return package;
    }

    [LinuxFact]
    public void F1_SealWithPassword_FailedStart_RefusesAndFlushes()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        tpm.FailStart = true;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password));

        Assert.Equal(StartFailedText + "ERROR: fake start", ex.Message);
        AssertNo(tpm, "tpm2_create");
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F2_UnsealWithPassword_FailedStart_RefusesAndFlushes()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        var package = SealedWithPassword(tpm, password);
        tpm.FailStart = true;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true, password));

        Assert.Equal(StartFailedText + "ERROR: fake start", ex.Message);
        AssertNo(tpm, "tpm2_unseal");
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F2b_UnsealWithPassword_NoSessionMemory_SaysSessionSlots()
    {
        const string stderr = "ERROR: Esys_StartAuthSession(0x903) - tpm:warn(2.0): out of memory for session contexts";
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        var package = SealedWithPassword(tpm, password);
        tpm.FailStart = true;
        tpm.StartStderr = stderr;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true, password));

        Assert.Equal(SessionSlotsText + stderr, ex.Message);
        AssertNo(tpm, "tpm2_unseal");
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F2c_Seal_NoSessionHandles_SaysSessionSlots()
    {
        const string stderr = "ERROR: Esys_StartAuthSession(0x905) - tpm:warn(2.0): out of session handles";
        var (tpm, scope) = Fake();
        using var _ = scope;
        tpm.FailStart = true;
        tpm.StartStderr = stderr;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32)));

        Assert.Equal(SessionSlotsText + stderr, ex.Message);
        AssertNo(tpm, "tpm2_create");
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F3_SealWithPassword_FailedCheck_RefusesAndFlushes()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        tpm.FailConfig = true;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password));

        Assert.Equal(CheckFailedText + "ERROR: fake config", ex.Message);
        AssertNo(tpm, "tpm2_create");
        AssertSessionFlushedOnceAndClosed(tpm);
        Assert.Null(tpm.CreateAuthFd); // the auth memfd is made only for tpm2_create, which never ran
    }

    [LinuxFact]
    public void F3b_Unseal_FailedCheck_RefusesAndFlushes()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        var package = Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32));
        tpm.Calls.Clear();
        tpm.FailConfig = true;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true));

        Assert.Equal(CheckFailedText + "ERROR: fake config", ex.Message);
        AssertNo(tpm, "tpm2_unseal");
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F4_Unseal_SessionWithoutEncrypt_Refuses()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        var package = Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32));
        tpm.Calls.Clear();
        tpm.SessionAttributes = "continuesession|decrypt";

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true));

        Assert.Equal(NotEncryptingText, ex.Message);
        AssertNo(tpm, "tpm2_unseal");
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F5_SealWithPassword_SessionWithoutDecrypt_Refuses()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        tpm.SessionAttributes = "continuesession|encrypt";

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password));

        Assert.Equal(NotEncryptingText, ex.Message);
        AssertNo(tpm, "tpm2_create");
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F6_SealWithPassword_FailedCreate_SaysSealingAndFlushes()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        tpm.FailCreate = true;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password));

        Assert.Equal("TPM operation failed while sealing the key to the TPM: ERROR: fake create", ex.Message);
        Assert.Single(tpm.Calls, c => c.Command == "tpm2_create");
        AssertSessionFlushedOnceAndClosed(tpm);
        Assert.False(IsOurMemfd(tpm.CreateAuthFd));
    }

    [LinuxFact]
    public void F7_SealWithPassword_CreateNotInstalled_SaysSoAndFlushes()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        tpm.FailToStart = "tpm2_create";

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password));

        Assert.Equal("Could not run 'tpm2_create' — tpm2-tools does not appear to be installed.", ex.Message);
        AssertSessionFlushedOnceAndClosed(tpm);
        Assert.NotNull(tpm.CreateAuthFd);
        Assert.False(IsOurMemfd(tpm.CreateAuthFd));
    }

    [LinuxFact]
    public void F7b_Unseal_SessionConfigNotInstalled_SaysSoAndFlushes()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        var package = Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32));
        tpm.Calls.Clear();
        tpm.FailToStart = "tpm2_sessionconfig";

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true));

        Assert.Equal("Could not run 'tpm2_sessionconfig' — tpm2-tools does not appear to be installed.", ex.Message);
        AssertNo(tpm, "tpm2_unseal");
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F8_UnsealWithPassword_WrongPassword_OneUnsealAndFlushes()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var right = Password();
        using var wrong = Password(0x01);
        var package = SealedWithPassword(tpm, right);

        var ex = Assert.Throws<VaultPasswordRefusedException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true, wrong));

        Assert.Equal(VaultPasswordMessages.WrongPasswordTpm, ex.Message);
        Assert.Equal(VaultPasswordRefusal.WrongPassword, ex.Reason);
        Assert.Single(tpm.Calls, c => c.Command == "tpm2_unseal");
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F9_UnsealWithPassword_Lockout_SaysLockoutAndFlushes()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        var package = SealedWithPassword(tpm, password);
        tpm.InLockout = true;

        var ex = Assert.Throws<VaultPasswordRefusedException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true, password));

        Assert.Equal(VaultPasswordMessages.TpmLockoutLinux, ex.Message);
        Assert.Equal(VaultPasswordRefusal.Lockout, ex.Reason);
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F10_Unseal_OtherFailure_SaysGenericAndFlushes()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        var package = Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32));
        tpm.Calls.Clear();
        tpm.UnsealStderr = "ERROR: other";

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true));

        Assert.Equal(
            "Could not unlock with the TPM. The sealed key may have been created on a different machine, the TPM may have been " +
            "cleared since enrolment, or config.json may be corrupted. tpm2-tools reported: ERROR: other", ex.Message);
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F11_UnsealWithPassword_FailedLoad_StartsNoSession()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        var package = SealedWithPassword(tpm, password);
        tpm.FailLoad = true;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true, password));

        Assert.Equal(
            "Could not unlock with the TPM. The sealed key may have been created on a different machine, the TPM may have been " +
            "cleared since enrolment, or config.json may be corrupted. tpm2-tools reported: ERROR: fake load", ex.Message);
        AssertNo(tpm, "tpm2_startauthsession");
        Assert.DoesNotContain(tpm.Calls, c => c.Command == "tpm2_flushcontext" && c.Args is not ["-t"]);
    }

    [LinuxFact]
    public void F12_SealWithPassword_FailedFlush_ReturnsNoPackage()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        tpm.FailFlush = true;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password));

        Assert.Equal(ClosingFailedText + "ERROR: fake flush", ex.Message);
        Assert.Single(tpm.Calls, c => c.Command == "tpm2_create");
        AssertSessionFlushedOnceAndClosed(tpm);
        Assert.False(IsOurMemfd(tpm.CreateAuthFd));
    }

    [LinuxFact]
    public void F13_UnsealWithPassword_FailedFlush_ZeroesTheKey()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        var package = SealedWithPassword(tpm, password);
        tpm.FailFlush = true;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true, password));

        Assert.Equal(ClosingFailedText + "ERROR: fake flush", ex.Message);
        var returned = Assert.IsType<byte[]>(tpm.UnsealStdout); // the very array the fake handed back as stdout
        Assert.Equal(32, returned.Length);
        Assert.All(returned, b => Assert.Equal(0, b));
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F14_UnsealWithPassword_WrongPasswordAndFailedFlush_StillSaysWrongPassword()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var right = Password();
        using var wrong = Password(0x01);
        var package = SealedWithPassword(tpm, right);
        tpm.FailFlush = true;

        var ex = Assert.Throws<VaultPasswordRefusedException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true, wrong));

        Assert.Equal(VaultPasswordMessages.WrongPasswordTpm, ex.Message);
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F15_UnsealWithPassword_FailedTransientFlushAfterStart_SaysClearingAndFlushes()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        var package = SealedWithPassword(tpm, password);
        tpm.FailTransientFlushAfterStart = true;

        var ex = Assert.Throws<TswapException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true, password));

        Assert.Equal("TPM operation failed while clearing prior TPM state: ERROR: fake transient flush", ex.Message);
        AssertNo(tpm, "tpm2_unseal");
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F16_UnsealWithPassword_SessionMemfdHeldByAnother_IsEmptyAfterwards()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var password = Password();
        var package = SealedWithPassword(tpm, password);
        tpm.HoldSessionMemfd = true;

        Tpm2ToolsInterop.Unseal(package, eccPrimary: true, password);

        using var held = Assert.IsType<FileStream>(tpm.HeldSession);
        Assert.True(tpm.HeldSessionLengthAtUnseal > 0); // the VALUE: marker was there while the unseal ran
        Assert.Equal(0, held.Length);
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    [LinuxFact]
    public void F17_UnsealWithPassword_WrongPassword_SessionMemfdHeldByAnother_IsEmptyAfterwards()
    {
        var (tpm, scope) = Fake();
        using var _ = scope;
        using var right = Password();
        using var wrong = Password(0x01);
        var package = SealedWithPassword(tpm, right);
        tpm.HoldSessionMemfd = true;

        var ex = Assert.Throws<VaultPasswordRefusedException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true, wrong));

        Assert.Equal(VaultPasswordMessages.WrongPasswordTpm, ex.Message);
        using var held = Assert.IsType<FileStream>(tpm.HeldSession);
        Assert.True(tpm.HeldSessionLengthAtUnseal > 0);
        Assert.Equal(0, held.Length);
        AssertSessionFlushedOnceAndClosed(tpm);
    }

    private static bool IsOurMemfd(int? fd)
    {
        if (fd is null)
            return false;
        try
        {
            var target = new FileInfo($"/proc/self/fd/{fd}").LinkTarget;
            return target is not null && target.StartsWith("/memfd:tswap-tpm-auth", StringComparison.Ordinal);
        }
        catch (IOException)
        {
            return false;
        }
    }
}

/// <summary>
/// tpm2-tools without a TPM, for <see cref="Tpm2ArgvTests"/>: it writes and reads the context files the real
/// tools would, keeps a sealed object's auth text in its public file, and answers a different auth on
/// <c>tpm2_unseal</c> with <c>Esys_Unseal(0x98E)</c>, or <c>0x921</c> when <see cref="InLockout"/>.
///
/// <para>Brief T76: it plays tpm2-tools' sessions too. <c>tpm2_startauthsession</c> writes a <c>SESSION:&lt;n&gt;</c>
/// marker to the <c>-S</c> file (in-process, so <c>/proc/self/fd/&lt;n&gt;</c> is the interop's memfd),
/// <c>tpm2_sessionconfig</c> checks it, <c>tpm2_flushcontext &lt;file&gt;</c> ends it, and <c>tpm2_create</c>/<c>tpm2_unseal</c>
/// refuse to run without a live, checked session (<c>fake: no encrypting session</c>). Like tpm2-tools, a
/// <c>tpm2_unseal</c> through the session appends the auth to the session file (<c>VALUE:&lt;auth&gt;</c>, the
/// <c>sessionValue</c> stand-in). The failure knobs are settable, so a test can seal first and then break the unseal.</para>
/// </summary>
[SupportedOSPlatform("linux")]
internal sealed class FakeTpm2Tools
{
    public sealed record Call(string Command, List<string> Args, byte[]? Stdin)
    {
        public string Normalised => Regex.Replace(
            Regex.Replace($"{Command} {string.Join(' ', Args)}", @"/[^ ]*/tswap-tpm-[^/ ]+", "<tmp>"), @"/proc/self/fd/\d+", "<fd>");

        /// <summary><c>tpm2_startauthsession</c> only: the <c>-S</c> path's link target while the start ran.</summary>
        public string? SessionLinkTarget { get; set; }
    }

    private sealed class Session(int id)
    {
        public int Id { get; } = id;
        public bool Checked { get; set; }
        public bool Flushed { get; set; }
    }

    private readonly Dictionary<string, Session> _sessions = [];
    private readonly HashSet<string> _primaries = [];
    private int _nextSessionId;
    private bool _startedInThisOperation;

    public List<Call> Calls { get; } = [];
    public List<(string Command, byte[] Buffer)> StdinBuffers { get; } = [];
    public List<string> CreateAuthTexts { get; } = [];
    public string? CreateAuthLinkTarget { get; private set; }
    public int? CreateAuthFd { get; private set; }
    public bool MemfdOpenAtStart { get; private set; }
    public bool MemfdOpenAfterStarted { get; private set; }
    public string? FailToStart { get; set; }
    public bool InLockout { get; set; }

    /// <summary>#502: what tpm2_createprimary prints; null: one fixed key per template, as one TPM does.</summary>
    public string? PrimaryOutput { get; set; }

    public static string DefaultPrimaryOutput(string algorithm, char digit = 'a') => algorithm.StartsWith("ecc", StringComparison.Ordinal)
        ? $"name-alg:\n  value: sha256\nsym-keybits: 128\nx: {new string(digit, 64)}\ny: {new string('b', 64)}\n"
        : $"name-alg:\n  value: sha256\nsym-keybits: 128\nrsa: {new string(digit, 512)}\n";

    public bool FailStart { get; set; }
    public string StartStderr { get; set; } = "ERROR: fake start";
    public bool FailConfig { get; set; }
    public string SessionAttributes { get; set; } = "continuesession|decrypt|encrypt";
    public bool FailFlush { get; set; }
    public bool FailTransientFlushAfterStart { get; set; }
    public bool FailCreate { get; set; }
    public bool FailLoad { get; set; }
    public string? UnsealStderr { get; set; }
    public bool HoldSessionMemfd { get; set; }

    /// <summary>
    /// False only for <see cref="Tpm2ArgvTests.EverySecretCarryingCall_UsesAFreshEncryptingSession"/>: tpm2_create and
    /// tpm2_unseal then also run without a session (<c>-p file:-</c> or no auth), so that test, not the fake, names the
    /// broken rule.
    /// </summary>
    public bool RequireSession { get; set; } = true;

    /// <summary>With <see cref="HoldSessionMemfd"/>: the fake's own open file description on the session memfd.</summary>
    public FileStream? HeldSession { get; private set; }

    /// <summary>With <see cref="HoldSessionMemfd"/>: the session file's length just after the unseal appended to it.</summary>
    public long HeldSessionLengthAtUnseal { get; private set; }

    /// <summary>The array the last successful <c>tpm2_unseal</c> returned as stdout (the very instance).</summary>
    public byte[]? UnsealStdout { get; private set; }

    public TpmToolRun Run(string command, IReadOnlyList<string> args, byte[]? stdin, Action? started)
    {
        var argList = args.ToList();
        var call = new Call(command, argList, stdin?.ToArray());
        Calls.Add(call);
        if (stdin is not null)
            StdinBuffers.Add((command, stdin));
        string? Arg(string flag) => argList.IndexOf(flag) is var i and >= 0 ? argList[i + 1] : null;

        if (command == "tpm2_create" && Arg("-p") is { } auth && auth.StartsWith("file:/proc/self/fd/", StringComparison.Ordinal))
        {
            CreateAuthFd = int.Parse(auth["file:/proc/self/fd/".Length..]);
            CreateAuthLinkTarget = new FileInfo(auth["file:".Length..]).LinkTarget;
            MemfdOpenAtStart = CreateAuthLinkTarget?.StartsWith("/memfd:", StringComparison.Ordinal) == true;
        }
        if (FailToStart == command)
            throw new TswapException($"Could not run '{command}' — tpm2-tools does not appear to be installed.");

        // What the real child read at its start, before tswap closes its copy of the memfd.
        string? createAuth = null;
        if (command == "tpm2_create" && Arg("-p") is { } p)
            createAuth = p.StartsWith("file:", StringComparison.Ordinal) ? File.ReadAllText(p["file:".Length..]) : p.ToLowerInvariant();
        started?.Invoke();
        if (command == "tpm2_create" && CreateAuthFd is { } fd)
            MemfdOpenAfterStarted = new FileInfo($"/proc/self/fd/{fd}").Exists;

        switch (command)
        {
            case "tpm2_getcap":
                if (argList is ["properties-fixed"])
                    _startedInThisOperation = false; // every Seal/Unseal starts here
                return new TpmToolRun(0, [], "");
            case "tpm2_flushcontext" when argList is ["-t"]:
                return FailTransientFlushAfterStart && _startedInThisOperation
                    ? new TpmToolRun(1, [], "ERROR: fake transient flush")
                    : new TpmToolRun(0, [], "");
            case "tpm2_flushcontext":
                return FlushSession(argList);
            case "tpm2_startauthsession":
                return StartSession(argList, call);
            case "tpm2_sessionconfig":
                if (argList is not [var configPath] || LiveSession(configPath) is not { } configured)
                    throw new InvalidOperationException($"fake: tpm2_sessionconfig {string.Join(' ', argList)} names no live session");
                if (FailConfig)
                    return new TpmToolRun(1, [], "ERROR: fake config");
                configured.Checked = true;
                return new TpmToolRun(0, Encoding.UTF8.GetBytes($"Session-Handle: 0x02000000\nSession-Attributes: {SessionAttributes}\n"), "");
            case "tpm2_createprimary":
                File.WriteAllText(Arg("-c")!, "primary");
                _primaries.Add(Arg("-c")!);
                return new TpmToolRun(0, Encoding.UTF8.GetBytes(PrimaryOutput ?? DefaultPrimaryOutput(Arg("-G")!)), "");
            case "tpm2_create":
                if (RequireSession && (Arg("-P") is not { } parentAuth || !parentAuth.StartsWith("session:", StringComparison.Ordinal)
                    || CheckedSession(parentAuth["session:".Length..]) is null))
                    return new TpmToolRun(1, [], "fake: no encrypting session");
                if (FailCreate)
                    return new TpmToolRun(1, [], "ERROR: fake create");
                if (createAuth is not null)
                    CreateAuthTexts.Add(createAuth);
                File.WriteAllText(Arg("-u")!, "AUTH:" + (createAuth ?? ""));
                File.WriteAllBytes(Arg("-r")!, stdin!);
                return new TpmToolRun(0, [], "");
            case "tpm2_load":
                if (FailLoad)
                    return new TpmToolRun(1, [], "ERROR: fake load");
                File.WriteAllText(Arg("-c")!, File.ReadAllText(Arg("-u")!) + "\n" + Convert.ToBase64String(File.ReadAllBytes(Arg("-r")!)));
                return new TpmToolRun(0, [], "");
            case "tpm2_unseal":
                return Unseal(Arg("-c")!, Arg("-p"), stdin);
            default:
                throw new InvalidOperationException($"unexpected {command}");
        }
    }

    private TpmToolRun StartSession(List<string> argList, Call call)
    {
        if (argList is not ["--hmac-session", "-c", var primary, "-S", var path] || !_primaries.Contains(primary) || !File.Exists(primary))
            throw new InvalidOperationException($"fake: tpm2_startauthsession {string.Join(' ', argList)} is not the salted, bound start");
        call.SessionLinkTarget = new FileInfo(path).LinkTarget;
        if (FailStart)
            return new TpmToolRun(1, [], StartStderr);
        var session = new Session(++_nextSessionId);
        File.WriteAllText(path, $"SESSION:{session.Id}");
        _sessions[path] = session;
        _startedInThisOperation = true;
        return new TpmToolRun(0, [], "");
    }

    private TpmToolRun FlushSession(List<string> argList)
    {
        if (argList is not [var path] || path.StartsWith('-'))
            throw new InvalidOperationException($"fake: tpm2_flushcontext {string.Join(' ', argList)} is not a one-session flush");
        if (FailFlush)
            return new TpmToolRun(1, [], "ERROR: fake flush");
        if (LiveSession(path) is not { } session)
            return new TpmToolRun(1, [], "ERROR: fake no session");
        session.Flushed = true;
        return new TpmToolRun(0, [], "");
    }

    // The session this fake started on path, if it was not flushed and the file still carries its marker.
    private Session? LiveSession(string path) =>
        _sessions.TryGetValue(path, out var session) && !session.Flushed && File.Exists(path)
            && File.ReadAllText(path).StartsWith($"SESSION:{session.Id}", StringComparison.Ordinal)
            ? session
            : null;

    private Session? CheckedSession(string path) => LiveSession(path) is { Checked: true } session ? session : null;

    private TpmToolRun Unseal(string loadedPath, string? auth, byte[]? stdin)
    {
        string sessionPath;
        string given;
        if (!RequireSession && auth is null or "file:-")
            return Unsealed(loadedPath, auth is null ? "" : Encoding.ASCII.GetString(stdin!));
        if (auth is null || !auth.StartsWith("session:", StringComparison.Ordinal))
            return new TpmToolRun(1, [], "fake: no encrypting session");
        var rest = auth["session:".Length..];
        if (rest.EndsWith("+file:-", StringComparison.Ordinal))
        {
            sessionPath = rest[..^"+file:-".Length];
            given = Encoding.ASCII.GetString(stdin!);
        }
        else
        {
            sessionPath = rest;
            given = "";
        }
        if (sessionPath.Contains('+') || (RequireSession && CheckedSession(sessionPath) is null))
            return new TpmToolRun(1, [], "fake: no encrypting session");

        // tpm2-tools saves the session when it closes it; ESYS's sessionValue then holds the auth.
        if (HoldSessionMemfd)
            HeldSession = new FileStream(sessionPath, FileMode.Open, FileAccess.Read);
        File.AppendAllText(sessionPath, $"\nVALUE:{given}");
        if (HeldSession is not null)
            HeldSessionLengthAtUnseal = HeldSession.Length;
        return Unsealed(loadedPath, given);
    }

    private TpmToolRun Unsealed(string loadedPath, string given)
    {
        if (UnsealStderr is not null)
            return new TpmToolRun(1, [], UnsealStderr);
        if (InLockout)
            return new TpmToolRun(1, [], "ERROR: Esys_Unseal(0x921) - tpm:warn(2.0): authorizations for objects subject to DA protection are not allowed at this time because the TPM is in DA lockout mode");
        var lines = File.ReadAllText(loadedPath).Split('\n');
        var sealedAuth = lines[0]["AUTH:".Length..];
        if (given != sealedAuth)
            return new TpmToolRun(1, [], "ERROR: Esys_Unseal(0x98E) - tpm:session(1):the authorization HMAC check failed and DA counter incremented");
        UnsealStdout = Convert.FromBase64String(lines[1]);
        return new TpmToolRun(0, UnsealStdout, "");
    }
}
