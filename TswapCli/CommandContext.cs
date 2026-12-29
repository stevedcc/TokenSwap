using TswapCli.Ssh;
using TswapCore;
using TswapCore.Vault;
using TswapCore.Vault.Fido2;

namespace TswapCli;

/// <summary>
/// Everything a command needs to execute, wired once at the composition root.
/// <paramref name="TestKey"/> is non-null only in Debug builds with TSWAP_TEST_KEY
/// set; <paramref name="SudoBypass"/> likewise only via TSWAP_TEST_SUDO_BYPASS.
/// </summary>
public sealed record CommandContext(
    IConsole Console,
    CliEnvironment Env,
    IVaultStore Storage,
    IYubiKeyService YubiKeys,
    VaultUnlocker Unlocker,
    byte[]? TestKey,
    bool SudoBypass)
{
    // Brief T7 item 3 (#180): the store is opened at first use, so a command that never touches
    // it (help, prompt, completion, ...) never resolves the config folder.
    //
    // `Storage` in this initialiser is the primary constructor's PARAMETER (initialisers see
    // parameters before members), not the Storage property below, which reads _storage.Value.
    // Renaming the parameter doesn't silently turn this into recursion: the initialiser would then
    // name the property, which a field initialiser can't (error CS0236), so it stops compiling
    // (checked). Don't "fix" that by moving this into a member that reads the property.
    // CommandContextTests covers both constructors.
    private Lazy<IVaultStore> _storage = new(() => Storage);

    /// <summary>
    /// A context whose store is opened by <paramref name="openStorage"/> on first use (the binary's
    /// composition, <see cref="CliHost"/>).
    /// </summary>
    public CommandContext(
        IConsole console,
        CliEnvironment env,
        Func<IVaultStore> openStorage,
        IYubiKeyService yubiKeys,
        VaultUnlocker unlocker,
        byte[]? testKey,
        bool sudoBypass)
        : this(console, env, (IVaultStore)null!, yubiKeys, unlocker, testKey, sudoBypass)
    {
        _storage = new(openStorage);
    }

    /// <summary>
    /// The vault store, opened on first use. Brief T16-S1 (ruling 5): a classic single-file vault is
    /// refused here, when the store opens, unless the running command works on one
    /// (<see cref="ClassicVaultAllowed"/>), so a command that never opens the store is unaffected.
    /// </summary>
    public IVaultStore Storage
    {
        get
        {
            var store = _storage.Value;
            // Once, at the first use: a command that has since written config.json (slot request on a
            // machine without a vault) must not refuse its own later reads.
            if (!_classicChecked)
            {
                if (!ClassicVaultAllowed && IsClassicVault(store))
                    throw ClassicVaultRefusal(Prefix);
                _classicChecked = true;
                // Brief T60 (#312), Task 4: a load whose merge sets a value aside warns, on every command (R23), on this
                // command's own stderr (never the load's writer, which may be TextWriter.Null).
                if (store is RecordVaultStore records)
                    records.ConflictCreated ??= record => ConflictWarnings.ForSecret(this, record);
            }
            return store;
        }
    }

    private bool _classicChecked;

    /// <summary>
    /// Brief T60 (#312), Task 4: the secrets <see cref="ConflictWarnings.ForSecret"/> warned about in this command
    /// (once per secret; <see cref="ConflictWarnings.Summary"/> leaves them out).
    /// </summary>
    internal HashSet<string> ConflictsWarned { get; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Brief T16-S1: whether the running command may open a classic vault
    /// (<see cref="ICliCommand.WorksOnClassicVault"/>); set by <see cref="CommandRegistry.Dispatch"/>.
    /// </summary>
    public bool ClassicVaultAllowed { get; set; }

    /// <summary>
    /// A classic vault: the single-file store holding an initialised vault, i.e. a
    /// <c>secrets.json.enc</c>, or a <c>config.json</c> that names a way to open one (a keyring, the
    /// two-YubiKey pair, or a single-slot TPM / Secure Enclave key). A folder with neither is not
    /// initialised (commands report that as before), and a <c>config.json</c> holding only a pending
    /// <c>slot request</c> belongs to a machine about to join a shared vault folder with
    /// <c>slot accept --vault-dir</c>: neither is refused. An unreadable config.json is left to the
    /// command, which reports it as before.
    /// </summary>
    internal static bool IsClassicVault(IVaultStore store)
    {
        if (store is not TswapCore.Storage classic)
            return false;
        if (classic.Owner.FileExists(classic.SecretsFile))
            return true;
        if (!classic.Owner.FileExists(classic.ConfigFile))
            return false;
        try
        {
            var config = classic.LoadConfig();
            return config.Keyring is not null || config.YubiKeySerials is { Count: > 0 }
                || config.TpmSealedKey is not null || config.SecureEnclaveWrappedKey is not null;
        }
        catch (Exception ex) when (ex is TswapException or System.Text.Json.JsonException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>Brief T16-S1 (ruling 5): the one refusal every command but init, migrate and export gives on a classic vault.</summary>
    internal static TswapException ClassicVaultRefusal(string prefix) => new(
        $"This is a classic single-file vault (secrets.json.enc), which tswap 0.2 only migrates. Run 'sudo {prefix} migrate " +
        $"--to-records' to convert it (or 'sudo {prefix} export <file>' to take your secrets out).");

    /// <summary>
    /// Brief T12: runs a Secure Enclave call as this vault folder's owner (see
    /// <see cref="VaultOwnerScope"/>); hand it to <see cref="HardwareServices.Enrolment"/>. It reads
    /// <see cref="Storage"/> only when a call runs.
    /// </summary>
    internal VaultOwnerScope OwnerScope => new(() => Storage);

    /// <summary>
    /// The clock every command reads the time from (created, modified, burned, export and backup
    /// times). The composition root (<see cref="CliHost"/>) hands the store chain the same instance.
    /// </summary>
    public TimeProvider Time { get; init; } = TimeProvider.System;

    /// <summary>
    /// Which chip this machine can offer (guided init); tests substitute their simulated one.
    /// </summary>
    public Func<MachineChip> ChipProbe { get; init; } = TswapCli.ChipProbe.Detect;

    /// <summary>
    /// How <c>run</c> starts its child: RedactingPty's runner for this console (tests substitute a fake
    /// that streams its output through the same redactor).
    /// </summary>
    public Func<RedactingPty.IPtyRunner> PtyRunner { get; init; } = RedactingPty.PtyRunnerFactory.Create;

    /// <summary>
    /// Brief T35 (#349): tswap's stdout as a Windows console whose mode <c>run</c> can switch (VT processing for the
    /// child's run); null when stdout is no console or not on Windows. Tests substitute a fake or null.
    /// </summary>
    internal Func<IConsoleOutputMode?> StdoutConsoleMode { get; init; } = WindowsVirtualTerminal.ForThisProcess;

    /// <summary>
    /// Brief T55 (#402): what <c>run</c> reads of the machine to find the file its child starts as on Windows, and whether
    /// that is an MSYS2 program (<see cref="MsysTarget"/>); a null probe starts every child as given. Null by default: only
    /// the composition root (<see cref="CliHost"/>) wires the real machine (<see cref="MsysTarget.Probe.ForThisProcess"/>),
    /// so no in-process test harness finds a Windows runner's Git for Windows (PR #424's CI: Git's
    /// <c>usr\bin\nice.exe</c>). Tests that need one substitute a fake file set.
    /// </summary>
    internal Func<MsysTarget.Probe?> MsysProbe { get; init; } = static () => null;

    /// <summary>Issue #251: the machine seams of <c>run</c>'s <c>{{@file}}</c> copies (null: the real machine).</summary>
    internal FilledFilesEnvironment? FilledFilesEnvironment { get; init; }

    /// <summary>
    /// The FIDO2 slots' key service (FIDO2 plan, task 4): Yubico's SDK on Linux and macOS
    /// (<see cref="CliHost.Fido2Service"/>); null in test mode unless a test sets it.
    /// </summary>
    public IFido2Service? Fido2 { get; init; }

    /// <summary>
    /// Opens the controlling terminal (FIDO2 plan, task 6: <see cref="ControllingTerminal.Open"/> in the binary, a
    /// script in tests); null, or a null result, means there is none. The FIDO2 PIN is read there
    /// (<see cref="Fido2PinPrompt"/>), never from stdin. The caller disposes what it opened.
    /// </summary>
    public Func<ITerminal?>? Terminal { get; init; }

    /// <summary>
    /// The OS whose order and wording the guided <c>init</c> uses for its list (FIDO2 plan, task 8): this one, unless a
    /// test words another's (as <see cref="YubiKeyAccessTexts.ExplainHidden"/> takes the OS).
    /// </summary>
    public System.Runtime.InteropServices.OSPlatform Os { get; init; } = YubiKeyAccessTexts.CurrentOs();

    /// <summary>
    /// #311: the operating-system user name recorded in a field change's who-record (null: the real lookup,
    /// <see cref="FieldWhoSource.ResolveUser"/> on this process; tests set it).
    /// </summary>
    public Func<string?>? UserLookup { get; init; }

    /// <summary>
    /// #311: whether the process runs elevated (sudo or Administrator) for the who-record (null: the real
    /// <see cref="Environment.IsPrivilegedProcess"/>; tests set it, so they never read the real privilege).
    /// </summary>
    public Func<bool>? ElevationLookup { get; init; }

    /// <summary>
    /// Brief T27: how <c>slot enrol --via</c> reaches the other machine (the <c>ssh</c> client from <c>PATH</c>; tests
    /// run the host's commands in process). Brief T28: with connection sharing on, so one enrolment logs in once where
    /// OpenSSH allows it.
    /// </summary>
    public ISshTransport Ssh { get; init; } = new ProcessSshTransport(shareConnection: true);

    /// <summary>Brief T28 test seams of <c>slot approve|merge --staged</c> (null outside tests).</summary>
    public Commands.StagedFileSeams? StagedSeams { get; init; }

    /// <summary>Brief T34 test seam of <c>slot enrol</c>'s local file access (null outside tests).</summary>
    public Commands.EnrolFileSeams? EnrolSeams { get; init; }

    /// <summary>Brief T74 test seams of <c>slot accept</c>'s and <c>slot request</c>'s files and secrets (null outside tests).</summary>
    public Commands.AcceptFileSeams? AcceptSeams { get; init; }

    /// <summary>Brief T6 test seams for <c>migrate --to-records</c> (null outside tests).</summary>
    public RecordMigrationSeams? MigrationSeams { get; init; }

    public string Prefix => Env.Prefix;
    public bool Verbose => Env.Verbose;

    /// <summary>
    /// Unlocks the vault; with several YubiKeys plugged in, <see cref="UnlockSelection"/> decides.
    /// <paramref name="warnIfNoTouch"/> (the changed-posture notice) is suppressed for commands that never expose
    /// secret values on stdout/stderr (names, burned, burn, check), and in test mode
    /// (matching the historical test-key bypass, which skipped the warning).
    /// </summary>
    public byte[] Unlock(Config config, bool warnIfNoTouch = true)
    {
        // Brief T7 item 5: no banner; one line only for a touch posture that changed since it was
        // last acknowledged.
        if (warnIfNoTouch && TestKey is null)
            SecurityWarnings.NoticeIfChanged(Console, config);
        // Brief T17 ruling 13: pass 2 (before pass 1 in the case of #484) asks the agent, pass 3 the terminal.
        // Task 4b: each key's remembered slot first, and the slot that opens is remembered.
        // FIDO2 plan, task 7: pass 4's PIN at the terminal and its touch line on stderr.
        return Tracked(Unlocker.Unlock(config, UnlockSelection(),
            new UnlockSources(AskAgent: AgentSource(config), Prompt: TerminalPasswordProvider.For(this, config))
            {
                Remembered = RememberedSlots,
                Fido2Pin = Fido2PinFor(config),
                Fido2Notice = Console.Error.WriteLine,
            }));
    }

    /// <summary>
    /// FIDO2 plan, task 7: the terminal's PIN source for an unlock of <paramref name="config"/>, opened only when the
    /// vault has a FIDO2 slot (so no other unlock looks for a terminal); null when there is none.
    /// </summary>
    private Fido2Pin? Fido2PinFor(Config config) => VaultUnlocker.HasFido2Slots(config) ? Fido2PinPrompt.For(this) : null;

    /// <summary>
    /// YubiKey SDK stage 1, task 4b (<c>slot add --yubikey</c> re-enrolling a key): <see cref="Unlock"/> without
    /// YubiKey <paramref name="excludeSerial"/>, with <paramref name="prompt"/> as pass 3's password (the command's one
    /// password, asked before its challenges or on first use).
    /// </summary>
    /// <remarks>
    /// Round 2: the slot that opened the vault isn't remembered here; it is handed to <paramref name="rememberLater"/>, so
    /// the caller writes the hint only after its own write (an abort before it leaves the machine-local file alone).
    /// </remarks>
    internal byte[] UnlockExcluding(Config config, int excludeSerial, TswapCore.VaultPassword.VaultPasswordProvider prompt,
        Action<byte[], int, byte[]> rememberLater)
    {
        if (TestKey is null)
            SecurityWarnings.NoticeIfChanged(Console, config);
        return Tracked(Unlocker.Unlock(config, UnlockSelection() with { ExcludeSerial = excludeSerial },
            new UnlockSources(AskAgent: AgentSource(config), Prompt: prompt)
            {
                Remembered = RememberedSlots,
                RememberLater = rememberLater,
                Fido2Pin = Fido2PinFor(config),
                Fido2Notice = Console.Error.WriteLine,
            }));
    }

    /// <summary>
    /// Task 4b: this machine's remembered YubiKey slots (<c>yubikey-slots.json</c> in the config folder, beside
    /// <c>config.json</c>), written through the store's owner-preserving file layer. The store as it is opened (not
    /// through <see cref="Storage"/>): a hint beside the config is no reason for the classic-vault refusal.
    /// </summary>
    internal RememberedYubiKeySlots RememberedSlots => _storage.Value is TswapCore.IFileVaultStore fileStore
        ? new(fileStore.ConfigDir, fileStore.Owner)
        : new(Env.ConfigDir, TswapCore.DirectoryOwnerMatcher.Default);

    /// <summary>
    /// Brief T17 task 11: how <see cref="Unlock"/> asks a running <c>tswap agent</c> (ruling 13's pass 2, or before pass 1: #484,
    /// <see cref="AgentUnlock"/>). <c>agent serve</c> and <c>broker serve</c> never come here: their own unlocks
    /// pass no agent source, so an agent never asks itself.
    /// </summary>
    internal Func<byte[]?>? AgentSource(Config config) => AgentUnlock.For(this, config);

    /// <summary>Test seam (ruling 8): sees each vault key an agent handed this command, after it was zeroed.</summary>
    internal static Action<ReadOnlySpan<byte>>? AgentKeyZeroedObserver;

    /// <summary>Test seam: sees each vault key (the array itself) when this command starts tracking it, before any zeroing.</summary>
    internal static Action<byte[]>? VaultKeyTrackedObserver;

    private readonly List<(byte[] Key, bool FromAgent)> _vaultKeys = [];

    /// <summary>A vault key from the agent, zeroed by <see cref="ZeroVaultKeys"/> when the command is done with it.</summary>
    internal void TrackAgentKey(byte[] key) => Track(key, fromAgent: true);

    /// <summary>
    /// A vault key <see cref="Unlock"/> or <see cref="UnlockExcluding"/> returned, whatever opened the vault (TPM,
    /// YubiKey, Secure Enclave, FIDO2, the agent): zeroed by <see cref="ZeroVaultKeys"/> when the command is done
    /// with it. A command that zeroes its key earlier loses nothing: zeroing twice is harmless.
    /// </summary>
    private byte[] Tracked(byte[] key)
    {
        Track(key, fromAgent: false);
        return key;
    }

    private void Track(byte[] key, bool fromAgent)
    {
        lock (_vaultKeys)
        {
            // The agent's key was tracked when it arrived (AgentUnlock), then comes back through Unlock: once only.
            if (_vaultKeys.Any(k => ReferenceEquals(k.Key, key)))
                return;
            _vaultKeys.Add((key, fromAgent));
        }
        VaultKeyTrackedObserver?.Invoke(key);
    }

    /// <summary>
    /// Zeroes every vault key this command unlocked (<see cref="CliRunner"/>'s <c>finally</c>); brief T17 ruling 8
    /// for the keys an agent handed it.
    /// </summary>
    internal void ZeroVaultKeys()
    {
        lock (_vaultKeys)
        {
            foreach (var (key, fromAgent) in _vaultKeys)
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
                if (fromAgent)
                    AgentKeyZeroedObserver?.Invoke(key);
            }
            _vaultKeys.Clear();
        }
    }

    /// <summary>
    /// How an unlock picks among several plugged-in YubiKeys (brief T7 item 4, #198):
    /// <c>TSWAP_YUBIKEY_SERIAL</c> if set; on a terminal a prompt on stderr (the touch-required key
    /// is the default); otherwise never a prompt (the unattended order).
    /// </summary>
    public YubiKeySelection UnlockSelection() => new()
    {
        Serial = ParseYubiKeySerialVariable(),
        Ask = Console.IsInputRedirected ? null : AskWhichKey,
    };

    private int? ParseYubiKeySerialVariable()
    {
        var value = Env.YubiKeySerialVariable;
        if (string.IsNullOrEmpty(value))
            return null;
        if (!int.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var serial))
            throw new TswapException($"TSWAP_YUBIKEY_SERIAL '{value}' is not a YubiKey serial number.");
        return serial;
    }

    /// <summary>The terminal prompt of an unlock: on stderr, so stdout stays the command's output.</summary>
    private int AskWhichKey(IReadOnlyList<int> serials, IReadOnlyList<bool?> postures, int defaultSerial)
    {
        var e = Console.Error;
        var defaultNumber = 1;
        e.WriteLine("\nSeveral YubiKeys that can unlock this vault are plugged in:");
        for (int i = 0; i < serials.Count; i++)
        {
            var posture = postures[i] switch { true => "touch required", false => "no touch", null => "touch unknown" };
            var isDefault = serials[i] == defaultSerial;
            if (isDefault)
                defaultNumber = i + 1;
            e.WriteLine($"  {i + 1}. Serial: {serials[i]} ({posture}{(isDefault ? ", default" : "")})");
        }
        while (true)
        {
            e.Write($"Select YubiKey (1-{serials.Count}, default {defaultNumber}): ");
            var input = Console.ReadLine()?.Trim();
            if (string.IsNullOrEmpty(input)) // a blank answer or end of input: the default
                return defaultSerial;
            if (int.TryParse(input, out var choice) && choice >= 1 && choice <= serials.Count)
                return serials[choice - 1];
            e.WriteLine($"Enter a number between 1 and {serials.Count}, or press Enter for the default.");
        }
    }

    /// <summary>Loads the secrets database, surfacing recoverable-vault warnings on stderr.</summary>
    public TswapCore.SecretsDb LoadSecrets(byte[] key)
        => Storage.LoadSecrets(key, Console.Error);

    /// <summary>
    /// Brief T16-S2: the vault as a <see cref="VaultView"/> (metadata first, values only where a
    /// command uses them), its load-time findings on stderr. Classic vaults were refused when the
    /// store opened (<see cref="Storage"/>), so the store is always a record store here.
    /// </summary>
    public VaultView OpenVault(byte[] key) => OpenVault(key, Console.Error);

    /// <summary>Brief B6 (D8a): <see cref="OpenVault(byte[])"/> with its load-time findings on <paramref name="warnings"/>.</summary>
    public VaultView OpenVault(byte[] key, TextWriter warnings) => new(RecordStore, key, warnings);

    /// <summary>
    /// Brief T16-S2b: the vault as a <see cref="VaultWriter"/> for the write commands (each record
    /// read alone, from its metadata on format 3), its findings on stderr. Classic vaults were
    /// refused when the store opened, as for <see cref="OpenVault"/>.
    /// </summary>
    public VaultWriter OpenVaultForWrite(byte[] key) => new(RecordStore, key, Console.Error);

    /// <summary>
    /// <see cref="Storage"/> as the record store it always is once a command runs (classic vaults were refused when
    /// the store opened); a <see cref="TswapException"/> for any other store.
    /// </summary>
    internal RecordVaultStore RecordStore =>
        Storage as RecordVaultStore ?? throw new TswapException("This command needs a record vault.");

    /// <summary>
    /// The key <c>create</c>/<c>rotate</c> ask for YubiKey entropy (any plugged-in key will do), chosen
    /// like an unlock's (brief T7 item 4): <c>TSWAP_YUBIKEY_SERIAL</c>, the stderr prompt on a
    /// terminal, otherwise the first plugged-in key without a prompt (an agent's <c>create</c> must
    /// not block).
    /// </summary>
    public int SelectEntropySerial()
    {
        var serials = YubiKeys.ListSerials();
        if (serials.Count == 0)
            throw new TswapException("No YubiKey detected. Please insert YubiKey.");
        return UnlockSelection().Order(serials, serials.Select(_ => (bool?)null).ToList(), serials)[0];
    }

    /// <summary>
    /// Picks one of <paramref name="serials"/>: the only one directly, else the prompt. Throws
    /// <see cref="TswapException"/> for an empty list. Used where only some of the plugged-in keys
    /// qualify (brief T4: enrolling a key that has no slot yet).
    /// </summary>
    public int ChooseSerialAmong(IReadOnlyList<int> serials)
    {
        if (serials.Count == 0)
            throw new TswapException("No YubiKey detected. Please insert YubiKey.");
        return serials.Count == 1 ? serials[0] : ChooseSerial(serials);
    }

    /// <summary>
    /// The same prompt, always shown (even for one key), with <paramref name="note"/> under the list: <c>yubikey
    /// setup</c> offers only the keyboard-reachable keys and says which other keys are plugged in but not offered.
    /// </summary>
    public int PromptForSerial(IReadOnlyList<int> serials, string? note)
    {
        if (serials.Count == 0)
            throw new TswapException("No YubiKey detected. Please insert YubiKey.");
        return ChooseSerial(serials, note);
    }

    private int ChooseSerial(IReadOnlyList<int> serials) => ChooseSerial(serials, note: null);

    private int ChooseSerial(IReadOnlyList<int> serials, string? note)
    {
        Console.Error.WriteLine("\nMultiple YubiKeys detected:");
        for (int i = 0; i < serials.Count; i++)
            Console.Error.WriteLine($"  {i + 1}. Serial: {serials[i]}");
        if (note is not null)
            Console.Error.WriteLine(note);
        Console.Error.Write($"Select YubiKey (1-{serials.Count}): ");
        var input = Console.ReadLine()?.Trim();
        if (string.IsNullOrEmpty(input))
            return serials[0]; // blank/EOF = default to the first key
        if (!int.TryParse(input, out var choice) || choice < 1 || choice > serials.Count)
            throw new TswapException($"Invalid selection. Enter a number between 1 and {serials.Count}.");
        return serials[choice - 1];
    }

    /// <summary>
    /// Writes a file this command produces (receipt, request, approve or export file) through the
    /// store's safe writer (<see cref="TswapCore.IFileVaultStore.WriteFile"/>), so under sudo it
    /// gets its folder's owner and a symlink at the path is replaced, never written through.
    /// </summary>
    public void WriteOutputFile(string path, string contents)
    {
        if (Storage is TswapCore.IFileVaultStore fileStore)
            fileStore.WriteFile(path, contents);
        else
            TswapCore.DirectoryOwnerMatcher.Default.WriteAtomic(path, System.Text.Encoding.UTF8.GetBytes(contents));
    }

    /// <summary>
    /// Brief T28: <see cref="WriteOutputFile(string, string)"/> for exact bytes (a staged file, or an approve file whose
    /// fingerprint is computed over the very buffer written).
    /// </summary>
    public void WriteOutputFile(string path, ReadOnlySpan<byte> bytes)
    {
        if (Storage is TswapCore.IFileVaultStore fileStore)
            fileStore.Owner.WriteAtomic(path, bytes);
        else
            TswapCore.DirectoryOwnerMatcher.Default.WriteAtomic(path, bytes);
    }

    /// <param name="reason">Brief T6: why sudo is needed here, for a command that needs it only sometimes.</param>
    public void RequireSudo(string commandName, string? reason = null)
    {
        if (SudoBypass) return;
        if (!Environment.IsPrivilegedProcess)
        {
            var msg = OperatingSystem.IsWindows()
                ? $"The '{commandName}' command requires an administrator prompt.\nRun tswap from an elevated command prompt."
                : $"The '{commandName}' command requires sudo.\nRun: sudo {Prefix} {commandName} ...";
            if (reason is not null)
                msg += "\n" + reason;
            throw new TswapException(msg);
        }
    }
}
