using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using TswapCore.Vault.Interop;
using TswapCore.VaultPassword;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests;

/// <summary>
/// Brief T17 task 8 against a TPM: a password slot's sealed object carries the stretched vault password as its
/// auth value. Trait-gated (<c>Category=Tpm</c>) like <see cref="LinuxTpmHardwareServiceTests"/>; run against a
/// local swtpm, never the machine's real TPM:
/// <code>
///   swtpm socket --tpm2 --tpmstate dir=&lt;tmp&gt; --server type=tcp,port=2321 --ctrl type=tcp,port=2322 --flags not-need-init,startup-clear
///   TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321 ./runtests.sh --tpm
/// </code>
/// Each wrong-password test counts towards the TPM's dictionary-attack counter. Issue #471: every test is gated
/// (<see cref="TpmGate"/>): it runs only when <c>TPM2TOOLS_TCTI</c> names a simulator or <c>TSWAP_TEST_REAL_TPM=1</c>,
/// and the six that fail an authorisation or read the lockout (<c>[TpmSimulatorFact]</c>) on a simulator only. On a
/// simulator the class clears the counter before each test with the empty lockout auth swtpm starts with; on any other
/// TPM it never touches the lockout.
/// </summary>
[SupportedOSPlatform("linux")]
[Trait("Category", "Tpm")]
[Collection(TpmDeviceCollection.Name)]
public sealed class LinuxTpmPasswordTests
{
    private readonly ITestOutputHelper _output;

    public LinuxTpmPasswordTests(ITestOutputHelper output)
    {
        _output = output;
        if (TpmGate.IsSimulator(Environment.GetEnvironmentVariable("TPM2TOOLS_TCTI")))
            TpmTestTools.Run("tpm2_dictionarylockout", null, "-c");
    }

    private static StretchedPassword Password(byte first) =>
        StretchedPassword.FromBytes(Enumerable.Range(0, 32).Select(i => i == 0 ? first : (byte)RandomNumberGenerator.GetInt32(256)).ToArray());

    private static byte[] Bytes(StretchedPassword p)
    {
        var b = new byte[StretchedPassword.Size];
        p.CopyTo(b);
        return b;
    }

    private static Config ConfigWith(byte[] hwBlob) =>
        new([], "", TestTime.Fixed, Backend: HardwareBackend.Tpm, TpmSealedKey: Convert.ToBase64String(hwBlob));

    /// <summary>
    /// Writes a package's public and private parts and loads them under a regenerated primary (issue #261: the ECC
    /// P-256 one, which every new package is sealed under); returns the loaded context path.
    /// </summary>
    private static string LoadPackage(byte[] package, DirectoryInfo tmp)
    {
        var pubLen = BitConverter.ToInt32(package, 0);
        var pub = Path.Combine(tmp.FullName, "seal.pub");
        var priv = Path.Combine(tmp.FullName, "seal.priv");
        File.WriteAllBytes(pub, package.AsSpan(4, pubLen).ToArray());
        File.WriteAllBytes(priv, package.AsSpan(4 + pubLen).ToArray());
        var primary = Path.Combine(tmp.FullName, "primary.ctx");
        var loaded = Path.Combine(tmp.FullName, "loaded.ctx");
        Assert.Equal(0, TpmTestTools.Run("tpm2_flushcontext", null, "-t").Exit);
        Assert.Equal(0, TpmTestTools.Run("tpm2_createprimary", null, "-C", "o", "-G", "ecc256", "-c", primary).Exit);
        Assert.Equal(0, TpmTestTools.Run("tpm2_flushcontext", null, "-t").Exit);
        Assert.Equal(0, TpmTestTools.Run("tpm2_load", null, "-C", primary, "-u", pub, "-r", priv, "-c", loaded).Exit);
        Assert.Equal(0, TpmTestTools.Run("tpm2_flushcontext", null, "-t").Exit);
        return loaded;
    }

    [TpmFact]
    public void SealUnseal_WithPassword_RoundTrips()
    {
        IHardwareEnrolmentService enrolment = new LinuxTpmHardwareService();
        using var password = Password(0x00); // a leading zero byte: raw bytes would have truncated to an empty auth
        var (kek, hwBlob) = enrolment.Enrol(password);

        Assert.True(TpmSlotBlob.HasHeader(hwBlob));
        Assert.Equal(kek, new LinuxTpmHardwareService().Unlock(ConfigWith(hwBlob), _ => 0, () => password.Clone()));
    }

    [TpmSimulatorFact]
    public void AuthValue_IsTheRaw32Bytes()
    {
        // Sealed through tswap with stretched bytes S: tpm2_unseal -p hex:<S> opens it, an empty auth doesn't.
        using var password = Password(0x00);
        var key = RandomNumberGenerator.GetBytes(32);
        var package = Tpm2ToolsInterop.Seal(key, password);
        var tmp = Directory.CreateTempSubdirectory("tswap-test-tpm-");
        try
        {
            var loaded = LoadPackage(package, tmp);

            var withHex = TpmTestTools.Run("tpm2_unseal", null, "-c", loaded, "-p", "hex:" + Convert.ToHexStringLower(Bytes(password)));
            Assert.Equal(0, withHex.Exit);
            Assert.Equal(key, withHex.Stdout);

            Assert.Equal(0, TpmTestTools.Run("tpm2_flushcontext", null, "-t").Exit);
            var empty = TpmTestTools.Run("tpm2_unseal", null, "-c", loaded);
            _output.WriteLine($"empty auth: exit {empty.Exit}, {empty.Stderr.Trim()}");
            Assert.NotEqual(0, empty.Exit);
            Assert.Contains("0x98E", empty.Stderr, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            tmp.Delete(recursive: true);
        }
    }

    [TpmSimulatorFact]
    public void WrongPassword_OneTpmAttempt_RightMessage()
    {
        using var right = Password(0x11);
        using var wrong = Password(0x22);
        IHardwareEnrolmentService enrolment = new LinuxTpmHardwareService();
        var (_, hwBlob) = enrolment.Enrol(right);
        List<string> calls = [];
        List<string> stderrs = [];
        TpmToolRunner real = Tpm2ToolsInterop.RunProcess;
        using var _ = Tpm2ToolsInterop.UseRunner((command, args, stdin, started) =>
        {
            calls.Add(command);
            var run = real(command, args, stdin, started);
            if (command == "tpm2_unseal")
                stderrs.Add(run.Stderr);
            return run;
        });

        var ex = Assert.Throws<VaultPasswordRefusedException>(() =>
            new LinuxTpmHardwareService().Unlock(ConfigWith(hwBlob), _ => 0, () => wrong.Clone()));

        _output.WriteLine("tpm2_unseal said: " + string.Join(" | ", stderrs).Trim());
        Assert.Equal(VaultPasswordMessages.WrongPasswordTpm, ex.Message);
        Assert.Equal(1, calls.Count(c => c == "tpm2_unseal"));
        Assert.Contains("0x98E", Assert.Single(stderrs), StringComparison.OrdinalIgnoreCase); // the code seen (ruling 18)
    }

    [TpmFact]
    public void Attributes_HaveNoNoda()
    {
        using var password = Password(0x33);
        var package = Tpm2ToolsInterop.Seal(RandomNumberGenerator.GetBytes(32), password);
        var tmp = Directory.CreateTempSubdirectory("tswap-test-tpm-");
        try
        {
            var pubLen = BitConverter.ToInt32(package, 0);
            var pub = Path.Combine(tmp.FullName, "seal.pub");
            File.WriteAllBytes(pub, package.AsSpan(4, pubLen).ToArray());

            var print = TpmTestTools.Run("tpm2_print", null, "-t", "TPM2B_PUBLIC", pub);
            var text = System.Text.Encoding.UTF8.GetString(print.Stdout);
            _output.WriteLine(text);

            Assert.Equal(0, print.Exit);
            var attributes = text.Split('\n').SkipWhile(l => !l.StartsWith("attributes:", StringComparison.Ordinal)).Skip(1).First().Trim();
            Assert.Equal("value: fixedtpm|fixedparent|userwithauth", attributes);
            Assert.DoesNotContain("noda", text, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            tmp.Delete(recursive: true);
        }
    }

    [TpmSimulatorFact]
    public void StrippedHeader_StillNeedsThePassword()
    {
        // Ruling 3: without the password bit the slot looks password-free; the unseal then has no auth, and the
        // TPM refuses (TPM_RC_AUTH_FAIL), which tswap reports as the stripped header. Issue #261: the password bit
        // is cleared and the ECC bit kept, so the right primary is rebuilt (the whole header removed is
        // LinuxTpmEccPrimaryTests.EccPackage_ThroughTheRsaPath_Fails; a v0.2.0 RSA slot below).
        IHardwareEnrolmentService enrolment = new LinuxTpmHardwareService();
        using var password = Password(0x44);
        var (_, hwBlob) = enrolment.Enrol(password);
        var (_, _, package) = TpmSlotBlob.Split(hwBlob);

        var ex = Assert.Throws<VaultPasswordRefusedException>(() =>
            new LinuxTpmHardwareService().Unlock(ConfigWith(TpmSlotBlob.Wrap(package, TpmSlotBlob.EccPrimary)), _ => 0, password: null));

        Assert.Equal(VaultPasswordMessages.StrippedHeader, ex.Message);
    }

    [TpmSimulatorFact]
    public void StrippedHeader_V020RsaSlot_StillNeedsThePassword()
    {
        // A v0.2.0 password slot (RSA, TSTP 0x01) with its header removed: read as a legacy package, the RSA
        // primary is its parent, and the TPM refuses the missing auth as before.
        using var password = Password(0x45);
        var package = TpmTestTools.V020Seal(RandomNumberGenerator.GetBytes(32), password);

        var ex = Assert.Throws<VaultPasswordRefusedException>(() =>
            new LinuxTpmHardwareService().Unlock(ConfigWith(package), _ => 0, password: null));

        Assert.Equal(VaultPasswordMessages.StrippedHeader, ex.Message);
    }

    // ------------------------------------------------------------------ brief T76: nothing secret on the wire

    /// <summary>32 bytes counting up from <paramref name="first"/>: distinct, non-zero, recognisable in a hex dump.</summary>
    private static byte[] Pattern(byte first) => [.. Enumerable.Range(0, 32).Select(i => (byte)(first + i))];

    /// <summary>
    /// A runner that traces <c>tpm2_startauthsession</c>, <c>tpm2_create</c> and <c>tpm2_unseal</c>
    /// (<see cref="TpmTestTools.RunTraced"/>) and records each one's wire bytes; every other call runs as tswap runs it.
    /// </summary>
    private static TpmToolRunner Traced(List<(string Command, string Wire)> wires) => (command, args, stdin, started) =>
    {
        if (command is not ("tpm2_startauthsession" or "tpm2_create" or "tpm2_unseal"))
            return Tpm2ToolsInterop.RunProcess(command, args, stdin, started);
        var run = TpmTestTools.RunTraced(command, args, stdin, started);
        wires.Add((command, TpmTestTools.Wire(run.Stderr)));
        return run;
    };

    /// <summary>Fails naming, by role only, every secret whose hex is in <paramref name="wire"/>.</summary>
    private static void AssertNotInClear(string wire, params (string Role, byte[] Bytes)[] secrets)
    {
        var leaked = secrets.Where(s => wire.Contains(Convert.ToHexStringLower(s.Bytes), StringComparison.Ordinal)).Select(s => s.Role).ToList();
        Assert.True(leaked.Count == 0, "in clear on the wire: " + string.Join(", ", leaked));
    }

    private static string WireOf(List<(string Command, string Wire)> wires, string command) =>
        Assert.Single(wires, w => w.Command == command).Wire;

    [TpmFact]
    public void Wire_SealWithPassword_CarriesNeitherAuthNorKey()
    {
        using var password = StretchedPassword.FromBytes(Pattern(0x10));
        var key = Pattern(0xA0);
        List<(string Command, string Wire)> wires = [];

        using (Tpm2ToolsInterop.UseRunner(Traced(wires)))
            Tpm2ToolsInterop.Seal(key, password);

        var wire = WireOf(wires, "tpm2_create");
        Assert.True(wire.Contains("00000153", StringComparison.Ordinal), "no TPM2_Create command in tpm2_create's trace");
        AssertNotInClear(wire, ("the stretched password", Pattern(0x10)), ("the key", key));
    }

    [TpmFact]
    public void Wire_SealWithoutPassword_CarriesNoKey()
    {
        var key = Pattern(0xA0);
        List<(string Command, string Wire)> wires = [];

        using (Tpm2ToolsInterop.UseRunner(Traced(wires)))
            Tpm2ToolsInterop.Seal(key);

        var wire = WireOf(wires, "tpm2_create");
        Assert.True(wire.Contains("00000153", StringComparison.Ordinal), "no TPM2_Create command in tpm2_create's trace");
        Assert.False(wire.Contains(Convert.ToHexStringLower(key), StringComparison.Ordinal), "the key is in clear on the wire");
    }

    [TpmFact]
    public void Wire_UnsealWithPassword_ReturnsNoKeyInClear()
    {
        using var password = StretchedPassword.FromBytes(Pattern(0x10));
        var key = Pattern(0xA0);
        var package = Tpm2ToolsInterop.Seal(key, password);
        List<(string Command, string Wire)> wires = [];

        byte[] recovered;
        using (Tpm2ToolsInterop.UseRunner(Traced(wires)))
            recovered = Tpm2ToolsInterop.Unseal(package, eccPrimary: true, password);

        Assert.True(recovered.SequenceEqual(key), "the unseal did not return the sealed key");
        var wire = WireOf(wires, "tpm2_unseal");
        Assert.True(wire.Contains("0000015e", StringComparison.Ordinal), "no TPM2_Unseal command in tpm2_unseal's trace");
        AssertNotInClear(wire, ("the key", key), ("the stretched password", Pattern(0x10)));
    }

    [TpmFact]
    public void Wire_UnsealWithoutPassword_ReturnsNoKeyInClear()
    {
        var key = Pattern(0xA0);
        var package = Tpm2ToolsInterop.Seal(key);
        List<(string Command, string Wire)> wires = [];

        byte[] recovered;
        using (Tpm2ToolsInterop.UseRunner(Traced(wires)))
            recovered = Tpm2ToolsInterop.Unseal(package, eccPrimary: true);

        Assert.True(recovered.SequenceEqual(key), "the unseal did not return the sealed key");
        var wire = WireOf(wires, "tpm2_unseal");
        Assert.True(wire.Contains("0000015e", StringComparison.Ordinal), "no TPM2_Unseal command in tpm2_unseal's trace");
        Assert.False(wire.Contains(Convert.ToHexStringLower(key), StringComparison.Ordinal), "the key is in clear on the wire");
    }

    /// <summary>
    /// Brief T76: tpm2_sessionconfig can't show salting, so the wire does. The <c>TPM2_StartAuthSession</c> command (tag
    /// <c>TPM_ST_NO_SESSIONS</c> 8001, a size, command code 00000176) names the primary as <c>tpmKey</c> (the salt key) and
    /// as <c>bind</c>, both transient handles (first byte 0x80, never <c>TPM_RH_NULL</c>), and carries a non-empty
    /// <c>encryptedSalt</c> after <c>nonceCaller</c>.
    /// </summary>
    [TpmFact]
    public void Wire_Start_IsSaltedAndBound()
    {
        using var password = StretchedPassword.FromBytes(Pattern(0x10));
        List<(string Command, string Wire)> wires = [];

        using (Tpm2ToolsInterop.UseRunner(Traced(wires)))
            Tpm2ToolsInterop.Unseal(Tpm2ToolsInterop.Seal(Pattern(0xA0), password), eccPrimary: true, password);

        var starts = wires.Where(w => w.Command == "tpm2_startauthsession").Select(w => w.Wire).ToList();
        Assert.True(starts.Count == 2, "expected one tpm2_startauthsession for the seal and one for the unseal");
        foreach (var wire in starts)
        {
            var commands = Regex.Matches(wire, "(?=80010000[0-9a-f]{4}00000176)").Where(m => m.Index % 2 == 0).ToList();
            Assert.True(commands.Count == 1, "not exactly one TPM2_StartAuthSession command in the trace");
            var at = commands[0].Index + 20; // tag (2 bytes), size (4), command code (4)
            var tpmKey = wire.Substring(at, 8);
            var bind = wire.Substring(at + 8, 8);
            Assert.True(tpmKey.StartsWith("80", StringComparison.Ordinal) && tpmKey != "40000007", "tpmKey is not a transient handle: the session is not salted");
            Assert.True(bind.StartsWith("80", StringComparison.Ordinal) && bind != "40000007", "bind is not a transient handle: the session is not bound");
            var nonceSize = Convert.ToInt32(wire.Substring(at + 16, 4), 16);
            var saltSize = Convert.ToInt32(wire.Substring(at + 20 + 2 * nonceSize, 4), 16);
            Assert.True(saltSize > 0, "encryptedSalt is empty: the session is not salted");
        }
    }

    /// <summary>
    /// Brief T76: the session changes the transport only. The sealed object's public area, made through the salted
    /// session, equals one made as v0.2.0 made it (no session) line for line, except the <c>keyedhash:</c> line: the
    /// <c>unique</c> digest over a fresh seed, different for every creation.
    /// </summary>
    [TpmFact]
    public void SessionSealedObject_HasTheSameFormat()
    {
        using var password = Password(0x00);
        var key = RandomNumberGenerator.GetBytes(32);

        var throughTswap = PrintPublic(Tpm2ToolsInterop.Seal(key, password));
        var asV020 = PrintPublic(TpmTestTools.V020Seal(key, password));
        _output.WriteLine(string.Join("\n", throughTswap));

        Assert.Equal(asV020.Count, throughTswap.Count);
        Assert.Single(throughTswap, l => l.StartsWith("keyedhash:", StringComparison.Ordinal));
        for (var i = 0; i < asV020.Count; i++)
            if (!asV020[i].StartsWith("keyedhash:", StringComparison.Ordinal))
                Assert.Equal(asV020[i], throughTswap[i]);
    }

    private static List<string> PrintPublic(byte[] package)
    {
        var tmp = Directory.CreateTempSubdirectory("tswap-test-tpm-");
        try
        {
            var pubLen = BitConverter.ToInt32(package, 0);
            var pub = Path.Combine(tmp.FullName, "seal.pub");
            File.WriteAllBytes(pub, package.AsSpan(4, pubLen).ToArray());
            var print = TpmTestTools.Run("tpm2_print", null, "-t", "TPM2B_PUBLIC", pub);
            Assert.Equal(0, print.Exit);
            return [.. System.Text.Encoding.UTF8.GetString(print.Stdout).Split('\n')];
        }
        finally
        {
            tmp.Delete(recursive: true);
        }
    }

    /// <summary>
    /// Brief T76: every session tswap starts is flushed, on success and on a refused password alike (swtpm's saved and
    /// loaded session lists are the same before and after).
    /// </summary>
    [TpmSimulatorFact]
    public void SealUnseal_LeavesNoSession()
    {
        var savedBefore = TpmTestTools.Run("tpm2_getcap", null, "handles-saved-session");
        var loadedBefore = TpmTestTools.Run("tpm2_getcap", null, "handles-loaded-session");
        Assert.Equal(0, savedBefore.Exit);
        Assert.Equal(0, loadedBefore.Exit);
        using var right = Password(0x77);
        using var wrong = Password(0x78);
        var key = RandomNumberGenerator.GetBytes(32);

        var package = Tpm2ToolsInterop.Seal(key, right);
        Assert.Equal(key, Tpm2ToolsInterop.Unseal(package, eccPrimary: true, right));
        var ex = Assert.Throws<VaultPasswordRefusedException>(() => Tpm2ToolsInterop.Unseal(package, eccPrimary: true, wrong));
        Assert.Equal(VaultPasswordMessages.WrongPasswordTpm, ex.Message);

        var savedAfter = TpmTestTools.Run("tpm2_getcap", null, "handles-saved-session");
        var loadedAfter = TpmTestTools.Run("tpm2_getcap", null, "handles-loaded-session");
        _output.WriteLine($"saved: [{savedAfter.Stdout.Length} bytes], loaded: [{loadedAfter.Stdout.Length} bytes]");
        Assert.Equal(savedBefore.Stdout, savedAfter.Stdout);
        Assert.Equal(loadedBefore.Stdout, loadedAfter.Stdout);
    }

    [TpmSimulatorFact]
    public void LockoutProbe_ReadsTheFlag()
    {
        // swtpm starts with an empty lockout auth.
        Assert.True(TpmLockoutProbe.IsLockoutAuthEmpty());
    }

    [TpmSimulatorFact]
    public void Lockout_RightMessage()
    {
        // A simulator only ([TpmSimulatorFact], issue #471): drive the TPM into dictionary-attack lockout with wrong
        // passwords, then check the message. The class's constructor clears the lockout again for the next test.
        using var right = Password(0x55);
        using var wrong = Password(0x66);
        IHardwareEnrolmentService enrolment = new LinuxTpmHardwareService();
        var (_, hwBlob) = enrolment.Enrol(right);
        var config = ConfigWith(hwBlob);

        VaultPasswordRefusedException? last = null;
        for (var i = 0; i < 64 && last?.Message != VaultPasswordMessages.TpmLockoutLinux; i++)
            last = Assert.Throws<VaultPasswordRefusedException>(() => new LinuxTpmHardwareService().Unlock(config, _ => 0, () => wrong.Clone()));

        Assert.Equal(VaultPasswordMessages.TpmLockoutLinux, last?.Message);
        TpmTestTools.Run("tpm2_dictionarylockout", null, "-c");
    }
}

/// <summary>
/// The TPM tests share one device, and <see cref="LinuxTpmPasswordTests.Lockout_RightMessage"/> puts it into
/// dictionary-attack lockout for a moment, which would fail any other TPM test running at the same time.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class TpmDeviceCollection
{
    public const string Name = "TPM device";
}
