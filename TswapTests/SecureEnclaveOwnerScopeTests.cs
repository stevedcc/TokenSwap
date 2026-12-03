using System.Text.Json;
using TswapCli;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using Xunit;
using FakeOwnership = TswapTests.FileOwnershipTests.FakeOwnership;

namespace TswapTests;

/// <summary>
/// Brief T12 (issue #157): under sudo the Secure Enclave, and only it, runs its calls as the owner
/// of the vault's config folder (T5's <see cref="DirectoryOwnerMatcher"/>, aimed at
/// <c>config.json</c>), so macOS asks the logged-in owner for Touch ID instead of root. These tests
/// run the binary's own composition (<see cref="CliHost"/>, through its Debug-only ownership seam)
/// with the simulated hardware (<c>TSWAP_TEST_KEY</c>) and the fake <see cref="IUnixOwnership"/>;
/// the simulated services report each call with the identity the fake is switched to at that moment.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class SecureEnclaveOwnerScopeTests : IDisposable
{
    private const uint UserUid = 1000;
    private const uint UserGid = 1001;
    private const string TestKeyHex = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

    private readonly string _root = Path.Combine(Path.GetTempPath(), "tswap-t12-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly List<(HardwareBackend Backend, string Call, (uint Uid, uint Gid)? As, string? SwitchPath)> _calls = [];
    private FakeOwnership? _fake;
    private Action<HardwareBackend, string> _onCall;

    public SecureEnclaveOwnerScopeTests()
    {
        Directory.CreateDirectory(_root);
        _onCall = (backend, call) => _calls.Add((backend, call, _fake?.Current, _fake?.CurrentPath));
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
            Directory.Delete(_root, true);
    }

    /// <summary>A config folder (created) under its own parent folder.</summary>
    private string Folder(string name)
    {
        var dir = Path.Combine(_root, name, "tswap");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static string ConfigJson(string dir) => Path.Combine(dir, "config.json");

    /// <summary>Runs through <see cref="CliHost"/> with the fake ownership <paramref name="fake"/> (null: no seam).</summary>
    private (int Exit, string Out, string Err) Run(string configDir, FakeOwnership? fake, string stdin, params string[] args)
    {
        var env = new Dictionary<string, string?>
        {
            ["TSWAP_CONFIG_DIR"] = configDir,
            ["TSWAP_TEST_KEY"] = TestKeyHex,
            ["TSWAP_TEST_SUDO_BYPASS"] = "1",
        };
        return RunWith(env, fake, stdin, args);
    }

    private (int Exit, string Out, string Err) RunWith(Dictionary<string, string?> env, FakeOwnership? fake, string stdin, string[] args)
    {
        _fake = fake;
        var console = new FakeConsole(stdin);
        using var observer = SimulatedHardwareService.ObserveCalls((backend, call) => _onCall(backend, call));
        var exit = fake is null
            ? CliHost.Run(args, console, name => env.GetValueOrDefault(name), isPrivileged: false, processPath: "/usr/local/bin/tswap")
            : CliHost.Run(args, console, name => env.GetValueOrDefault(name), isPrivileged: false, processPath: "/usr/local/bin/tswap", ownershipForTests: fake);
        return (exit, console.OutText, console.ErrorText);
    }

    private string Ok(string configDir, FakeOwnership? fake, string stdin, params string[] args)
    {
        var (exit, stdout, stderr) = Run(configDir, fake, stdin, args);
        Assert.True(exit == 0, $"'{string.Join(' ', args)}' failed ({exit}): {stderr}\n{stdout}");
        return stdout;
    }

    /// <summary>For tests below the CLI: a scope over an unprivileged store, so it never switches.</summary>
    internal static VaultOwnerScope NoSwitchScope() =>
        new(() => new Storage(Path.GetTempPath(), new DirectoryOwnerMatcher(new FakeOwnership(privileged: false, euid: UserUid))));

    private static FakeOwnership Root(uint dirUid = UserUid, uint dirGid = UserGid) => new(privileged: true, euid: 0, dirUid, dirGid);

    private static string RecoveryKeyFrom(string initOutput)
    {
        var lines = initOutput.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
        return lines[lines.IndexOf("Recovery Private Key (base64):") + 1];
    }

    private static Config LoadConfig(string dir) =>
        JsonSerializer.Deserialize(File.ReadAllText(ConfigJson(dir)), TswapJsonContext.Default.Config)!;

    /// <summary>
    /// Brief T16-S1: a copy of the record vault in <paramref name="from"/> on another machine's folder
    /// <paramref name="to"/>: its config (pointing at the copy, with its own origin id) and its vault
    /// folder. (The vaults these tests copy used to be classic: config.json and secrets.json.enc.)
    /// </summary>
    private static void CopyVault(string from, string to)
    {
        var config = LoadConfig(from);
        var copy = Path.Combine(to, "vault");
        RecordVaultTestSupport.CopyFolder(config.VaultDir!, copy);
        File.WriteAllText(ConfigJson(to), JsonSerializer.Serialize(
            config with { VaultDir = copy, OriginId = RecordVaultStore.NewOriginId() }, TswapJsonContext.Default.Config));
    }

    private static byte[] OwnSlotBlob(string dir)
    {
        var config = LoadConfig(dir);
        var keyring = config.Store == RecordVaultStore.StoreName
            ? KeyringCodec.Decode(File.ReadAllBytes(Path.Combine(config.VaultDir!, "keyring")))
            : KeyringCodec.Decode(Convert.FromBase64String(config.Keyring!));
        return keyring.Slots.Single(s => Convert.ToBase64String(s.SlotId) == config.KeyringSlotId).HwBlob!;
    }

    /// <summary>A Secure Enclave vault (made unprivileged) holding one secret.</summary>
    private string SecureEnclaveVault(string name = "mac")
    {
        var dir = Folder(name);
        Ok(dir, null, "", "init", "--secure-enclave", "--with-touch");
        Ok(dir, null, "s3cret\ns3cret\n", "add", "db");
        _calls.Clear();
        return dir;
    }

    /// <summary>A TPM vault (made unprivileged) holding one secret; returns its recovery key.</summary>
    private (string Dir, string RecoveryKey) TpmVault(string name = "router")
    {
        var dir = Folder(name);
        var key = RecoveryKeyFrom(Ok(dir, null, "", "init", "--tpm"));
        Ok(dir, null, "router-pw\nrouter-pw\n", "add", "router");
        _calls.Clear();
        return (dir, key);
    }

    private void AssertSecureEnclaveCallsRanAsTheOwner(string call, string configDir)
    {
        var seCalls = _calls.Where(c => c.Backend == HardwareBackend.SecureEnclave).ToList();
        Assert.Contains(seCalls, c => c.Call == call);
        Assert.All(seCalls, c =>
        {
            Assert.Equal((UserUid, UserGid), c.As);
            Assert.Equal(ConfigJson(configDir), c.SwitchPath);
        });
    }

    // --- the Secure Enclave runs inside the owner switch ---

    [UnixFact("no identity switch on Windows")]
    public void Privileged_SecureEnclaveVault_Get_UnlocksAsTheFoldersOwner_AndReturnsTheValue()
    {
        var dir = SecureEnclaveVault();

        var value = Ok(dir, Root(), "", "get", "db").Trim();

        Assert.Equal("s3cret", value);
        AssertSecureEnclaveCallsRanAsTheOwner("Unlock", dir);
    }

    [UnixTheory]
    [InlineData("--with-touch")]
    [InlineData("--no-touch")]
    public void Privileged_InitSecureEnclave_CreatesTheKeyAsTheFoldersOwner(string touch)
    {
        var dir = Folder("mac");

        Ok(dir, Root(), "", "init", "--secure-enclave", touch);

        AssertSecureEnclaveCallsRanAsTheOwner("Enrol", dir);
        Ok(dir, null, "ok\nok\n", "add", "check");
        Assert.Equal("ok", Ok(dir, null, "", "get", "check").Trim());
    }

    [UnixFact]
    public void Privileged_SlotRequestSecureEnclave_CreatesTheKeyAsTheFoldersOwner()
    {
        var dir = Folder("mac");

        Ok(dir, Root(), "", "slot", "request", "--secure-enclave", "--with-touch", Path.Combine(dir, "request.json"));

        AssertSecureEnclaveCallsRanAsTheOwner("Enrol", dir);
        Assert.NotNull(LoadConfig(dir).PendingSlotHwBlob);
    }

    [UnixFact]
    public void Privileged_RecoverSecureEnclave_CreatesTheKeyAsTheFoldersOwner()
    {
        var (router, recoveryKey) = TpmVault();
        var dir = Folder("mac");
        CopyVault(router, dir);

        Ok(dir, Root(), recoveryKey + "\n", "recover", "--secure-enclave", "--with-touch");

        AssertSecureEnclaveCallsRanAsTheOwner("Enrol", dir);
        Assert.Equal(HardwareBackend.SecureEnclave, LoadConfig(dir).Backend);
        Assert.Equal("router-pw", Ok(dir, null, "", "get", "router").Trim());
    }

    [UnixFact]
    public void Privileged_SlotAcceptOfAPendingSecureEnclaveRequest_UnwrapsAsTheFoldersOwner()
    {
        var (router, _) = TpmVault();
        var dir = Folder("mac");
        var request = Path.Combine(dir, "request.json");
        var approve = Path.Combine(dir, "approve.json");
        Ok(dir, null, "", "slot", "request", "--secure-enclave", "--with-touch", request);
        Ok(router, null, "", "slot", "approve", request, approve);
        _calls.Clear();

        Ok(dir, Root(), "", "slot", "accept", approve);

        AssertSecureEnclaveCallsRanAsTheOwner("Unlock", dir);
        Ok(dir, null, "mac-pw\nmac-pw\n", "add", "mac"); // the accepted slot opens the vault
        Assert.Equal("mac-pw", Ok(dir, null, "", "get", "mac").Trim());
    }

    // --- only the Secure Enclave ---

    [UnixFact]
    public void Privileged_TpmVault_InitAndUnlock_RunWithoutASwitch()
    {
        var dir = Folder("router");

        Ok(dir, Root(), "", "init", "--tpm");
        Ok(dir, Root(), "pw\npw\n", "add", "router");
        var value = Ok(dir, Root(), "", "get", "router").Trim();

        Assert.Equal("pw", value);
        Assert.Contains(_calls, c => c.Backend == HardwareBackend.Tpm && c.Call == "Enrol");
        Assert.Contains(_calls, c => c.Backend == HardwareBackend.Tpm && c.Call == "Unlock");
        Assert.All(_calls, c => Assert.Equal(HardwareBackend.Tpm, c.Backend));
        Assert.All(_calls, c => Assert.Null(c.As));
    }

    // --- when there is no switch ---

    [Fact]
    public void NotPrivileged_SecureEnclaveVault_NoSwitchAtAll_AndTheValueComesBack()
    {
        var dir = SecureEnclaveVault();
        var fake = new FakeOwnership(privileged: false, euid: UserUid);

        var value = Ok(dir, fake, "", "get", "db").Trim();

        Assert.Equal("s3cret", value);
        Assert.Equal(0, fake.SwitchAttempts);
        Assert.Contains(_calls, c => c.Backend == HardwareBackend.SecureEnclave && c.Call == "Unlock" && c.As is null);
    }

    [UnixFact]
    public void Privileged_FolderOwnedByRoot_NoSwitch_AndTheValueComesBack()
    {
        var dir = SecureEnclaveVault();
        var fake = Root(dirUid: 0, dirGid: 0);

        var value = Ok(dir, fake, "", "get", "db").Trim();

        Assert.Equal("s3cret", value);
        Assert.Equal(0, fake.SwitchAttempts);
        Assert.Contains(_calls, c => c.Backend == HardwareBackend.SecureEnclave && c.Call == "Unlock" && c.As is null);
    }

    // Decision 2: AsOwner(path) acts as the owner of path's nearest existing PARENT folder, so the
    // scope must name config.json (whose parent is the config folder), not the config folder.
    [UnixFact]
    public void Privileged_ConfigFolderAndItsParentOwnedByDifferentUsers_TheSwitchGoesToTheConfigFoldersOwner()
    {
        var dir = SecureEnclaveVault();
        var fake = Root(dirUid: 2000, dirGid: 2001); // the parent (and everything else)
        fake.Owners[dir] = (UserUid, UserGid);

        var value = Ok(dir, fake, "", "get", "db").Trim();

        Assert.Equal("s3cret", value);
        AssertSecureEnclaveCallsRanAsTheOwner("Unlock", dir);
    }

    /// <summary>
    /// Where the Secure Enclave's own scope falls in a privileged run: the number of its switch
    /// attempt and of its owner read (failing it by path is impossible: the config read and the scope
    /// both name config.json). Measured on a run in each of <paramref name="dirs"/> (the same command,
    /// in identical vault states) and asserted equal, so a command whose sequence changes between runs
    /// (e.g. a first run narrowing folder modes) fails here loudly instead of mis-targeting.
    /// </summary>
    private (int SwitchAttempt, int OwnerRead) ScopePoint(string[] dirs, string stdin, params string[] args)
    {
        (int, int) Measure(string dir)
        {
            var probe = Root();
            var point = (-1, -1);
            string? inside = null;
            var record = _onCall;
            _onCall = (backend, _) =>
            {
                if (backend == HardwareBackend.SecureEnclave)
                    (point, inside) = ((probe.SwitchAttempts - 1, probe.OwnerReads - 1), probe.CurrentPath);
            };
            Ok(dir, probe, stdin, args);
            _onCall = record;
            Assert.Equal(ConfigJson(dir), inside); // what was measured is the Secure Enclave's own switch
            return point;
        }
        var points = dirs.Select(Measure).ToList();
        Assert.All(points, p => Assert.Equal(points[0], p));
        Assert.True(points[0].Item1 > 0, $"no file switch before the Secure Enclave's ({points[0].Item1})");
        _calls.Clear();
        return points[0];
    }

    private int SecureEnclaveSwitchAttempt(string dir, params string[] args) => ScopePoint([dir, dir], "", args).SwitchAttempt;

    private string SwitchFailure(string dir) => $"Could not switch to uid {UserUid} for {ConfigJson(dir)}; nothing was done with it.";

    [UnixFact]
    public void Privileged_TheSwitchFails_TheCommandFailsWithT5sError_AndTheSecureEnclaveIsNeverCalled()
    {
        var dir = SecureEnclaveVault();
        var scopeAttempt = SecureEnclaveSwitchAttempt(dir, "get", "db");
        var fake = Root();
        fake.FailSwitchAt = scopeAttempt;

        var (exit, stdout, stderr) = Run(dir, fake, "", "get", "db");

        Assert.Equal(1, exit);
        Assert.Contains(SwitchFailure(dir), stderr);
        Assert.DoesNotContain(VaultUnlocker.ForeignHardwareSlotHint, stderr); // fix round 1: T5's error unchanged
        Assert.DoesNotContain("s3cret", stdout);
        Assert.Empty(_calls); // no fallback to root
        Assert.Equal(scopeAttempt, fake.Switches.Count); // the reads before it did happen
    }

    // Fix round 1 (orchestrator's ruling, MiMo 1, GLM F1): a failed owner switch is a hard stop. In a
    // keyring vault that also has a one-key YubiKey slot (which would open it), the command fails
    // with T5's message alone: no "another machine" hint, no YubiKey slot tried.
    [UnixFact]
    public void Privileged_TheSwitchFails_InAVaultWithAYubiKeySlot_IsAHardStop()
    {
        var dir = SecureEnclaveVault();
        Ok(dir, null, "", "slot", "add", "--yubikey");
        Assert.Equal("s3cret", Ok(dir, null, "", "get", "db").Trim());
        var scopeAttempt = SecureEnclaveSwitchAttempt(dir, "get", "db");
        var fake = Root();
        fake.FailSwitchAt = scopeAttempt;

        var (exit, stdout, stderr) = Run(dir, fake, "", "get", "db");

        Assert.Equal(1, exit);
        Assert.Contains(SwitchFailure(dir), stderr);
        Assert.DoesNotContain(VaultUnlocker.ForeignHardwareSlotHint, stderr);
        Assert.DoesNotContain("own backend failed too", stderr); // the YubiKey slots' error, had they been tried
        Assert.DoesNotContain("s3cret", stdout);
        Assert.Empty(_calls);
    }

    // Round 2 (MiMo round 2, finding 1): every failure to establish the owner identity at the
    // scope is the hard-stop type, including T5's "could not read the folder's owner" refusal.
    [UnixFact]
    public void Privileged_TheFoldersOwnerCannotBeReadAtTheScope_IsAHardStop()
    {
        var dir = SecureEnclaveVault();
        Ok(dir, null, "", "slot", "add", "--yubikey"); // a slot that would open the vault
        var (_, ownerRead) = ScopePoint([dir, dir], "", "get", "db");
        var fake = Root();
        fake.FailOwnerReadAt = ownerRead;

        var (exit, stdout, stderr) = Run(dir, fake, "", "get", "db");

        Assert.Equal(1, exit);
        Assert.Contains($"Running as root, but could not read the owner of {dir}; refusing to touch config.json there as root.", stderr);
        Assert.DoesNotContain(VaultUnlocker.ForeignHardwareSlotHint, stderr);
        Assert.DoesNotContain("own backend failed too", stderr);
        Assert.DoesNotContain("s3cret", stdout);
        Assert.Empty(_calls);
        Assert.Equal(ownerRead + 1, fake.OwnerReads); // nothing read an owner after the refusal
    }

    [UnixFact]
    public void Scope_TheFoldersOwnerCannotBeRead_ThrowsOwnerSwitchException_AndTheActionNeverRuns()
    {
        var dir = Folder("mac");
        var fake = Root();
        fake.FailOwnerReadAt = 0;
        var scope = new VaultOwnerScope(() => new Storage(dir, new DirectoryOwnerMatcher(fake)));
        var ran = false;

        var ex = Assert.Throws<OwnerSwitchException>(() => scope.Run(() => ran = true));

        Assert.Equal($"Running as root, but could not read the owner of {dir}; refusing to touch config.json there as root.", ex.Message);
        Assert.False(ran);
    }

    // The action's own failures are not identity failures: they keep their type.
    [Fact]
    public void Scope_AFailureOfTheActionItself_KeepsItsType()
    {
        var scope = new VaultOwnerScope(() => new Storage(_root));

        var ex = Assert.Throws<TswapException>(() => scope.Run<int>(() => throw new TswapException("the hardware said no")));

        Assert.Equal("the hardware said no", ex.Message);
    }

    // Round 2 (MiMo round 2, finding 2): the hard stop reaches the CLI root from the enrolment path
    // too, and nothing is written.
    [UnixFact]
    public void Privileged_InitSecureEnclave_TheSwitchFails_ExitsWithT5sError_AndWritesNothing()
    {
        var (attempt, _) = ScopePoint([Folder("probe1"), Folder("probe2")], "", "init", "--secure-enclave", "--with-touch");
        var dir = Folder("mac");
        var fake = Root();
        fake.FailSwitchAt = attempt;

        var (exit, _, stderr) = Run(dir, fake, "", "init", "--secure-enclave", "--with-touch");

        Assert.Equal(1, exit);
        Assert.Contains(SwitchFailure(dir), stderr);
        Assert.Empty(_calls);
        Assert.Empty(Directory.GetFileSystemEntries(dir));
    }

    [UnixFact]
    public void Privileged_RecoverSecureEnclave_TheSwitchFails_ExitsWithT5sError_AndChangesNothing()
    {
        var (router, recoveryKey) = TpmVault();
        string Copy(string name)
        {
            var copy = Folder(name);
            CopyVault(router, copy);
            // Brief T61 P-1 (sanctioned): the router's seen-keyring too, so the copy's keyring read writes no baseline.
            foreach (var seen in Directory.GetFiles(router, "seen-keyring-*"))
                File.Copy(seen, Path.Combine(copy, Path.GetFileName(seen)));
            return copy;
        }
        var (attempt, _) = ScopePoint([Copy("probe1"), Copy("probe2")], recoveryKey + "\n", "recover", "--secure-enclave", "--with-touch");
        var dir = Copy("mac");
        // Every file, the vault folder's included (brief T16-S1: the copy is a record vault).
        var before = Directory.GetFiles(dir, "*", SearchOption.AllDirectories).Order().Select(f => (f, Convert.ToHexString(File.ReadAllBytes(f)))).ToList();
        var fake = Root();
        fake.FailSwitchAt = attempt;

        var (exit, _, stderr) = Run(dir, fake, recoveryKey + "\n", "recover", "--secure-enclave", "--with-touch");

        Assert.Equal(1, exit);
        Assert.Contains(SwitchFailure(dir), stderr);
        Assert.Empty(_calls);
        Assert.Equal(before, Directory.GetFiles(dir, "*", SearchOption.AllDirectories).Order().Select(f => (f, Convert.ToHexString(File.ReadAllBytes(f)))).ToList());
    }

    // MiMo 2: the exception type the brief asks for, below the CLI (which shows only the message).
    [UnixFact]
    public void Scope_ASwitchThatFails_ThrowsT5sOwnerSwitchException_AndTheActionNeverRuns()
    {
        var dir = Folder("mac");
        var fake = Root();
        fake.FailSwitchAt = 0;
        var scope = new VaultOwnerScope(() => new Storage(dir, new DirectoryOwnerMatcher(fake)));
        var ran = false;

        var ex = Assert.Throws<OwnerSwitchException>(() => scope.Run(() => ran = true));

        Assert.Equal(SwitchFailure(dir), ex.Message);
        Assert.False(ran);
        Assert.Empty(fake.Switches);
    }

    // GLM F2 / MiMo 8: first init with no config folder yet: the scope acts as the owner of the
    // nearest existing folder (the folder-to-be's parent, the user's).
    [UnixFact]
    public void Privileged_InitSecureEnclave_BeforeTheConfigFolderExists_CreatesTheKeyAsItsParentsOwner()
    {
        var parent = Path.Combine(_root, "home");
        Directory.CreateDirectory(parent);
        var dir = Path.Combine(parent, "tswap");
        var fake = Root(dirUid: 2000, dirGid: 2001);
        fake.Owners[parent] = (UserUid, UserGid);

        Ok(dir, fake, "", "init", "--secure-enclave", "--with-touch");

        var enrol = Assert.Single(_calls, c => c.Backend == HardwareBackend.SecureEnclave && c.Call == "Enrol");
        Assert.Equal((UserUid, UserGid), enrol.As);
        Assert.Equal(ConfigJson(dir), enrol.SwitchPath);
        Ok(dir, null, "ok\nok\n", "add", "check");
        Assert.Equal("ok", Ok(dir, null, "", "get", "check").Trim());
    }

    // MiMo 6: Backend and IsSimulated touch no hardware, so they never enter the scope.
    [Fact]
    public void Decorator_BackendAndIsSimulated_NeverEnterTheScope_EnrolDoes()
    {
        var opened = 0;
        var scope = new VaultOwnerScope(() => { opened++; return new Storage(_root); });
        var se = Assert.Single(HardwareServices.UnlockBackends(Convert.FromHexString(TestKeyHex), scope),
            b => b.Backend == HardwareBackend.SecureEnclave);

        _ = se.Backend;
        _ = se.IsSimulated;
        Assert.Equal(0, opened);

        ((IHardwareEnrolmentService)se).Enrol(password: null);
        Assert.Equal(1, opened);
    }

    // --- the factory (decision 3) ---

    [Fact]
    public void Factory_TheSecureEnclaveServiceIsTheDecorator_AndPassesBackendAndIsSimulatedThrough()
    {
        var key = Convert.FromHexString(TestKeyHex);
        var scope = new VaultOwnerScope(() => new Storage(_root));

        var backends = HardwareServices.UnlockBackends(key, scope);
        var se = Assert.Single(backends, b => b.Backend == HardwareBackend.SecureEnclave);
        var tpm = Assert.Single(backends, b => b.Backend == HardwareBackend.Tpm);
        var enrolSe = HardwareServices.Enrolment(HardwareBackend.SecureEnclave, key, scope);
        var enrolTpm = HardwareServices.Enrolment(HardwareBackend.Tpm, key, scope);

        Assert.IsType<OwnerScopedHardwareService>(se);
        Assert.True(se.IsSimulated);
        Assert.IsType<OwnerScopedHardwareService>(enrolSe);
        Assert.Equal(HardwareBackend.SecureEnclave, enrolSe.Backend);
        Assert.True(enrolSe.IsSimulated);
        Assert.IsNotType<OwnerScopedHardwareService>(tpm);
        Assert.IsNotType<OwnerScopedHardwareService>(enrolTpm);
    }

    [Fact]
    public void Factory_WithoutTestKey_OnThisOs_TheSecureEnclaveIsTheDecoratorOrAbsent()
    {
        var scope = new VaultOwnerScope(() => new Storage(_root));

        var backends = HardwareServices.UnlockBackends(testKey: null, scope);

        if (OperatingSystem.IsMacOS())
        {
            var se = Assert.Single(backends, b => b.Backend == HardwareBackend.SecureEnclave);
            Assert.IsType<OwnerScopedHardwareService>(se);
            Assert.False(se.IsSimulated);
            Assert.IsType<OwnerScopedHardwareService>(HardwareServices.Enrolment(HardwareBackend.SecureEnclave, null, scope));
        }
        else
        {
            Assert.DoesNotContain(backends, b => b.Backend == HardwareBackend.SecureEnclave);
            Assert.Throws<TswapException>(() => HardwareServices.Enrolment(HardwareBackend.SecureEnclave, null, scope));
        }
        Assert.DoesNotContain(backends, b => b is OwnerScopedHardwareService && b.Backend != HardwareBackend.SecureEnclave);
    }

    // T11's flag byte: the decorator hands requirePresence through unchanged.
    [UnixTheory]
    [InlineData("--with-touch", 1)]
    [InlineData("--no-touch", 0)]
    public void Privileged_TheDecoratorPassesRequirePresenceThrough(string touch, byte flag)
    {
        var dir = Folder("mac");

        Ok(dir, Root(), "", "init", "--secure-enclave", touch);

        var blob = OwnSlotBlob(dir);
        Assert.Equal(12 + 16 + 32 + 1, blob.Length);
        Assert.Equal(flag, blob[^1]);
    }

    // T7's lazy store: building the decorated backends resolves no folder.
    [UnixTheory("HOME/XDG are the Unix inputs")]
    [InlineData("help")]
    [InlineData("prompt")]
    [InlineData("completion", "bash")]
    public void WithTheBackendsWired_AVaultFreeCommand_NeverResolvesTheStore(params string[] args)
    {
        var fake = Root();
        var env = new Dictionary<string, string?> { ["TSWAP_TEST_KEY"] = TestKeyHex }; // no HOME, no TSWAP_CONFIG_DIR

        var (exit, stdout, stderr) = RunWith(env, fake, "", args);

        Assert.True(exit == 0, $"exit {exit}: {stderr}");
        Assert.NotEqual("", stdout.Trim());
        Assert.DoesNotContain("config folder", stderr);
        // MiMo 4: opening the store (VaultStores.Open) first probes config.json through the owner
        // matcher, which reads its folder's owner under a privileged fake: no owner read means the
        // store was never opened (and on Linux, with no HOME, resolving the folder would fail the command).
        Assert.Equal(0, fake.OwnerReads);
        Assert.Equal(0, fake.SwitchAttempts);
    }
}
