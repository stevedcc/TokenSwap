using System.Text.Json;
using TswapCli;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using Xunit;

namespace TswapTests;

/// <summary>
/// One simulated machine of a fleet (brief T5): its own config dir, the YubiKeys plugged into it
/// (<see cref="SimulatedYubiKeyService"/>), and optionally a simulated TPM or Secure Enclave
/// (<see cref="SimulatedHardwareService"/>, keyed by that machine's own key, so a blob sealed on
/// one machine fails on another). Commands run in process through <see cref="CliRunner"/>.
/// Setting <see cref="Tpm"/> to null (or another key) between commands models the TPM being
/// unavailable or cleared.
/// </summary>
public sealed class FleetMachine : IDisposable
{
    public FleetMachine(string name, SimulatedYubiKeyService? keys = null)
    {
        Dir = Path.Combine(Path.GetTempPath(), $"tswap-fleet-{name}-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(Dir);
        Keys = keys ?? SimulatedYubiKeyService.WithKeys();
        DefaultAgentSocket = OperatingSystem.IsWindows()
            ? Path.Combine(Dir, "run", "agent.sock")
            : Path.Combine("/tmp", "tswap-fa-" + Guid.NewGuid().ToString("N")[..8], "agent.sock");
        AgentSocket = DefaultAgentSocket;
    }

    public string Dir { get; }

    public SimulatedYubiKeyService Keys { get; set; }

    /// <summary>This machine's simulated TPM key, or null for no TPM.</summary>
    public byte[]? Tpm { get; set; }

    /// <summary>This machine's simulated Secure Enclave key, or null for none.</summary>
    public byte[]? SecureEnclave { get; set; }

    public bool Sudo { get; set; } = true;

    /// <summary>
    /// Brief T28 (A8): whether this machine's commands see a sudo escalation (privileged with a non-root
    /// <c>SUDO_USER</c>, <see cref="CliEnvironment.SudoEscalated"/>); <see cref="Sudo"/> is only the sudo bypass.
    /// </summary>
    public bool SudoEscalated { get; set; }

    /// <summary>Brief T28: the seams of the staged approve and merge (null: none).</summary>
    public TswapCli.Commands.StagedFileSeams? StagedSeams { get; set; }

    /// <summary>Brief T34: the seam of <c>slot enrol</c>'s local file access (null: none).</summary>
    public TswapCli.Commands.EnrolFileSeams? EnrolSeams { get; set; }

    /// <summary>Brief T74: the seams of <c>slot accept</c>'s and <c>slot request</c>'s files, sweep and secrets (null: none).</summary>
    public TswapCli.Commands.AcceptFileSeams? AcceptSeams { get; set; }

    /// <summary>
    /// Guided init: the chip this machine's <c>init</c> sees, instead of the one <see cref="SecureEnclave"/> /
    /// <see cref="Tpm"/> give (null: those), e.g. a chip that is present but unusable.
    /// </summary>
    public Func<MachineChip>? ChipOverride { get; set; }

    /// <summary>Brief T67 (#461): the global <c>-v</c> flag for this machine's commands.</summary>
    public bool Verbose { get; set; }

    /// <summary>Brief T7 item 4: the TSWAP_YUBIKEY_SERIAL value this machine's commands see (null: unset).</summary>
    public string? YubiKeySerialVariable { get; set; }

    /// <summary>The console of the last command run (brief T7 item 4: did it read stdin?).</summary>
    public FakeConsole? LastConsole { get; private set; }

    /// <summary>The ownership policy this machine's storage applies (null: the real one).</summary>
    public DirectoryOwnerMatcher? Ownership { get; set; }

    /// <summary>Brief T6: the test seams of <c>migrate --to-records</c> (null: none).</summary>
    public RecordMigrationSeams? MigrationSeams { get; set; }

    /// <summary>FIDO2 plan, task 8: this machine's FIDO2 keys (null: no FIDO2 service, as in test mode).</summary>
    internal FakeFido2Keys? Fido2Keys { get; set; }

    /// <summary>FIDO2 plan, task 8: the controlling terminal its commands see (null: none).</summary>
    internal FakeTerminal? Terminal { get; set; }

    /// <summary>FIDO2 plan, task 8: the OS the guided init words and orders its list for (null: this one).</summary>
    public System.Runtime.InteropServices.OSPlatform? Os { get; set; }

    /// <summary>Brief T27: the SSH transport this machine's <c>slot enrol --via</c> uses (null: the context's default).</summary>
    internal TswapCli.Ssh.ISshTransport? Ssh { get; set; }

    /// <summary>Brief T6: the record store's time seam (null: the system clock).</summary>
    public Func<DateTimeOffset>? Clock { get; set; }

    /// <summary>
    /// Brief T14 item 4: one clock for this machine's commands (<see cref="CommandContext.Time"/>)
    /// and its store, as the composition root wires it (null: <see cref="Clock"/> for the store, the
    /// system clock for the commands).
    /// </summary>
    public TimeProvider? Time { get; set; }

    /// <summary>
    /// Brief T56 (#382): the current folder this machine's commands see (<see cref="CliEnvironment.CurrentDirectory"/>);
    /// null keeps the real one. A test makes it throw to play a deleted folder.
    /// </summary>
    public Func<string>? CurrentDirectory { get; set; }

    /// <summary>
    /// Brief T16-S2: run on the record store of each command this machine runs, before the command,
    /// so a test can watch what it decrypts (<c>ValueDecrypted</c>, <c>RecordDecrypted</c>). Null: none.
    /// </summary>
    public Action<RecordVaultStore>? StoreOpened { get; set; }

    /// <summary>Brief T6: the record store's vault folder (from config.json), or null for a classic vault.</summary>
    public string? VaultDir => File.Exists(ConfigPath) ? Config.VaultDir : null;

    /// <summary>Brief T6: the record store's records folder.</summary>
    public string RecordsDir => Path.Combine(VaultDir!, "records");

    /// <summary>Brief T6: the record files (hashed names) in <see cref="RecordsDir"/>.</summary>
    public string[] RecordFiles => Directory.Exists(RecordsDir)
        ? Directory.GetFiles(RecordsDir).Select(Path.GetFileName).Where(n => n!.Length == 64).Select(n => n!).Order().ToArray()
        : [];

    public string ConfigPath => Path.Combine(Dir, "config.json");

    public string SecretsPath => Path.Combine(Dir, "secrets.json.enc");

    public string ConfigText => File.ReadAllText(ConfigPath);

    public string PathOf(string name) => Path.Combine(Dir, name);

    public Config Config => JsonSerializer.Deserialize(ConfigText, TswapJsonContext.Default.Config)!;

    public Keyring Keyring => Config.Store == RecordVaultStore.StoreName
        ? KeyringCodec.Decode(File.ReadAllBytes(Path.Combine(VaultDir!, "keyring")))
        : KeyringCodec.Decode(Convert.FromBase64String(Config.Keyring!));

    public string[] Backups => Directory.GetFiles(Dir, "config.json.bak-*");

    public (int Exit, string Out, string Err) Run(string stdin, params string[] args) =>
        Run(new FakeConsole(stdin), args);

    /// <summary>Runs with stdout and stderr in one stream (T7 fix round 1: their order), returning it.</summary>
    public (int Exit, string Text) RunInterleaved(string stdin, params string[] args)
    {
        var (exit, text, _) = Run(new FakeConsole(stdin) { Interleaved = true }, args);
        return (exit, text);
    }

    /// <summary>#253: runs with stdout redirected (a pipe, a log, an agent's tool), stdin redirected too.</summary>
    public (int Exit, string Out, string Err) RunWithStdoutRedirected(string stdin, params string[] args) =>
        Run(new FakeConsole(stdin) { IsOutputRedirected = true }, args);

    /// <summary>Runs with stdin as an interactive terminal (not redirected).</summary>
    public (int Exit, string Out, string Err) RunOnTerminal(string stdin, params string[] args) =>
        Run(new FakeConsole(stdin) { IsInputRedirected = false }, args);

    /// <summary>
    /// Brief T34: as <see cref="RunOnTerminal"/>, with the terminal showing what is typed at a line read
    /// (<see cref="FakeConsole.EchoesTypedLines"/>), so a test can tell a read that shows nothing.
    /// </summary>
    public (int Exit, string Out, string Err) RunOnEchoingTerminal(string stdin, params string[] args) =>
        Run(new FakeConsole(stdin) { IsInputRedirected = false, EchoesTypedLines = true }, args);

    /// <summary>
    /// Brief T17 task 11: the <c>TSWAP_AGENT_SOCK</c> value this machine's commands see. By default a socket in
    /// this machine's own folder, so a test never meets the user's real agent; null models an unset variable
    /// (sudo drops it), where the path comes from the vault owner's uid.
    /// </summary>
    public string? AgentSocket { get; set; }

    /// <summary>
    /// The default <see cref="AgentSocket"/>. On Unix <c>/tmp/tswap-fa-&lt;8 hex&gt;/agent.sock</c>, its folder made by the
    /// agent (0700) and removed with this machine: not under <see cref="Dir"/>, because a long temp folder (macOS's
    /// <c>/var/folders/…/T</c>, or any long <c>TMPDIR</c>) pushes that path past the 103-byte socket limit (CI run
    /// 41619549912). On Windows <c>&lt;Dir&gt;/run/agent.sock</c>, which the agent never uses (its pipe has its own name).
    /// </summary>
    public string DefaultAgentSocket { get; }

    private (int Exit, string Out, string Err) Run(FakeConsole console, string[] args)
    {
        LastConsole = console;
        var ctx = Context(console, args);
        var exit = CliRunner.Run(ctx, args);
        return (exit, console.OutText, console.ErrorText);
    }

    /// <summary>
    /// Brief T17 task 11: the context one command of this machine runs with (what <see cref="Run(string, string[])"/>
    /// builds), for a test that runs a command itself, e.g. the <c>agent serve</c> child in process.
    /// </summary>
    public CommandContext Context(FakeConsole console, string[] args)
    {
        var env = new CliEnvironment
        {
            Prefix = "tswap", ConfigDir = Dir, Verbose = Verbose, CommandArgs = args, YubiKeySerialVariable = YubiKeySerialVariable,
            AgentSocketVariable = AgentSocket, SudoEscalated = SudoEscalated,
            CurrentDirectory = CurrentDirectory ?? Directory.GetCurrentDirectory,
        };
        List<IHardwareKeyService> backends = [];
        if (Tpm is not null) backends.Add(new SimulatedHardwareService(HardwareBackend.Tpm, Tpm));
        if (SecureEnclave is not null) backends.Add(new SimulatedHardwareService(HardwareBackend.SecureEnclave, SecureEnclave));
        var fido2 = Fido2Keys is null ? null : new TswapCore.Vault.Fido2.Fido2Service(Fido2Keys);
        var unlocker = new VaultUnlocker(Keys, overrideKey: null, additionalBackends: backends, fido2: fido2);
        // The test key is what HardwareServices.Enrolment seals to (init/request --tpm|--secure-enclave).
        var storeTime = Time ?? (Clock is null ? null : new FuncTimeProvider(Clock));
        var store = VaultStores.Open(Dir, Ownership, storeTime, console.Error);
        if (store is RecordVaultStore records)
            StoreOpened?.Invoke(records);
        var ctx = new CommandContext(console, env, store, Keys, unlocker, TestKey: Tpm ?? SecureEnclave, SudoBypass: Sudo)
        {
            MigrationSeams = MigrationSeams,
            StagedSeams = StagedSeams,
            EnrolSeams = EnrolSeams,
            AcceptSeams = AcceptSeams,
            Time = Time ?? TimeProvider.System,
            ChipProbe = ChipOverride ?? (() => new MachineChip(SecureEnclave is not null ? HardwareBackend.SecureEnclave : Tpm is not null ? HardwareBackend.Tpm : null, null)),
            Fido2 = fido2,
            Terminal = Terminal is { } terminal ? terminal.Open : null,
            Os = Os ?? YubiKeyAccessTexts.CurrentOs(),
            // Brief T35 A15: no in-process test reaches a real console's mode, also in a suite run from a Windows console.
            StdoutConsoleMode = () => null,
            // Brief T55: no in-process test reads the real machine's programs (Git for Windows on a Windows runner).
            MsysProbe = () => null,
        };
        return Ssh is null ? ctx : ctx with { Ssh = Ssh };
    }

    /// <summary>Runs and asserts success, returning stdout.</summary>
    public string Ok(string stdin, params string[] args)
    {
        var (exit, stdout, stderr) = Run(stdin, args);
        Assert.True(exit == 0, $"'{string.Join(' ', args)}' failed: {stderr}\n{stdout}");
        return stdout;
    }

    /// <summary>Reads a secret with this machine's current hardware.</summary>
    public string Get(string name)
    {
        var (exit, stdout, stderr) = Run("", "get", name);
        Assert.True(exit == 0, $"get {name} failed: {stderr}");
        return stdout.Trim();
    }

    /// <summary>
    /// Copies this machine's vault into <paramref name="other"/>: a classic vault's config and
    /// secrets files; a record vault's config and its vault folder (into the other machine's
    /// <c>vault</c>, its config pointing there, with an origin id of its own, as a copy moved to
    /// another machine gets). Brief T16-S1: init makes record vaults, so most copies are those.
    /// </summary>
    public void CopyVaultTo(FleetMachine other)
    {
        if (Config.Store != RecordVaultStore.StoreName)
        {
            File.Copy(ConfigPath, other.ConfigPath, overwrite: true);
            File.Copy(SecretsPath, other.SecretsPath, overwrite: true);
            return;
        }
        var copy = Path.Combine(other.Dir, "vault");
        if (Directory.Exists(copy))
            Directory.Delete(copy, true);
        RecordVaultTestSupport.CopyFolder(VaultDir!, copy);
        File.WriteAllText(other.ConfigPath, JsonSerializer.Serialize(
            Config with { VaultDir = copy, OriginId = RecordVaultStore.NewOriginId() }, TswapJsonContext.Default.Config));
    }

    public void Dispose()
    {
        if (Directory.Exists(Dir))
            Directory.Delete(Dir, true);
        // Unix: the agent's folder is outside Dir.
        if (!OperatingSystem.IsWindows() && Path.GetDirectoryName(DefaultAgentSocket) is { } agentDir && Directory.Exists(agentDir))
            Directory.Delete(agentDir, true);
    }
}
