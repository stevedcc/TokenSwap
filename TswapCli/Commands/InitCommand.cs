using System.Security.Cryptography;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using TswapCore.VaultPassword;

namespace TswapCli.Commands;

/// <summary>
/// Brief T16-S1 (ruling 4): <c>init</c> makes a record vault (one file per secret, shareable by
/// sync tools): in <c>&lt;config dir&gt;/vault</c>, or in <c>--folder &lt;dir&gt;</c> (absent or empty, e.g. a
/// Syncthing or cloud-drive folder), with the <c>record-format</c> marker, so it writes record
/// format 3 from the start. The two-YubiKey XOR vault can no longer be created (a record store needs
/// a keyring; XOR vaults exist only to be migrated). On a config folder holding a classic vault
/// <c>init</c> refuses.
///
/// <para>Guided init (v0.2.0): a plain <c>init</c> at a terminal is the guided setup
/// (<see cref="GuidedInit"/>: this machine's YubiKeys and chip, several slots around one vault key);
/// <c>--yubikey</c> is the one-YubiKey vault a plain <c>init</c> made before, <c>--tpm</c> and
/// <c>--secure-enclave</c> are unchanged. A plain <c>init</c> without a terminal is refused (it can't
/// ask), and <c>--keyring</c>, a no-op since every vault got a keyring, is removed: refused with what
/// to run instead, so a script that passed it learns of the change instead of getting a vault it
/// didn't ask for.</para>
/// </summary>
public sealed class InitCommand : ICliCommand
{
    public string Name => "init";
    /// <summary>Final review: <c>init --fido2</c> with a touch flag, refused as <c>slot add</c> refuses one.</summary>
    internal const string Fido2TouchFlagRefusal =
        "--with-touch and --no-touch are for --secure-enclave: a FIDO2 slot always asks for the key's PIN and a touch.";

    public string HelpUsage => $"init [--yubikey|--fido2 [--serial <n>]|--tpm|{SecureEnclaveTouchChoice.Flags}] {VaultPasswordChoice.Flags} [--no-recovery|--recovery-key-out <file>] [--folder <dir>] | init --vault-dir <shared folder>";
    public string Description => "Create a record vault (one file per secret, shareable by sync tools) in <config dir>/vault, or in --folder <dir> (absent or empty, e.g. a sync folder). At a terminal, plain init is a guided setup: it lists this machine's YubiKeys and other security keys, and TPM or Secure Enclave, makes a slot for each one you pick, and shows how to add other machines. Without a terminal, name the slot: --yubikey (one YubiKey; add keys with 'slot add --yubikey'), --tpm (Windows/Linux) or --secure-enclave (macOS; needs --with-touch, Touch ID or password on every unlock, or --no-touch: no prompt, read its warning). --fido2 names the slot too but still needs a terminal: one security key's FIDO2 credential (any brand with hmac-secret and a FIDO2 PIN; on Linux and macOS other brands than YubiKeys need libfido2), its PIN typed at the terminal and a touch on every unlock (--serial picks a YubiKey by its serial on Linux and macOS). Plus a recovery slot unless --no-recovery; its key is printed once, and when stdout is not a terminal init refuses unless --recovery-key-out <file> names a new file for it (readable by you only; never overwritten). --password gives the slot a vault password (asked for on a terminal when neither --password nor --no-password is given). --vault-dir joins a folder another machine shares";
    public bool RequiresSudo => false;

    /// <summary>Brief T16-S1: init runs on a classic vault's config folder only to refuse with its own message.</summary>
    public bool WorksOnClassicVault => true;

    /// <summary>The only arguments <c>init</c> accepts, each at most once (#177); <c>--folder</c> takes a value.</summary>
    private static readonly string[] KnownFlags = [YubiKeyFlag, Fido2Flag, "--tpm", "--secure-enclave", "--no-recovery"];

    private const string FolderFlag = "--folder";
    private const string YubiKeyFlag = "--yubikey";
    private const string Fido2Flag = "--fido2";

    /// <summary>Guided init: the removed flag, refused before anything else (a no-op until v0.2.0).</summary>
    private const string KeyringFlag = "--keyring";

    internal const string KeyringRefusal =
        "--keyring is gone: run plain 'tswap init' for the guided setup, or name the slot with --yubikey, --tpm or --secure-enclave.";

    /// <summary>#253: stdout is not a terminal, a recovery slot is wanted, and no file was named for its key.</summary>
    internal const string RecoveryKeyNeedsTerminal =
        "'tswap init' prints the recovery key, and stdout is not a terminal here (it could end up in a log or an agent's context). " +
        "Write it to a new file with --recovery-key-out <file>, or use --no-recovery.";

    internal const string NoTerminalRefusal =
        "'tswap init' without a terminal needs the slot named: --yubikey, --tpm, or --secure-enclave with --with-touch or --no-touch.";

    public int Execute(CommandContext ctx, string[] args)
    {
        var c = ctx.Console;

        // Brief T6 decision 8: join a vault folder another machine already shares.
        if (args.Contains("--vault-dir"))
        {
            if (args is not ["--vault-dir", var folder] || folder.StartsWith("--"))
                throw new UsageException($"{ctx.Prefix} init --vault-dir <existing shared vault folder> (no other flags)");
            return ExecuteJoin(ctx, folder);
        }

        // Guided init: --keyring is gone. Refused first, where #177's flag check runs, so it comes
        // before any other refusal, prompt or hardware, whatever else the arguments say.
        if (args.Contains(KeyringFlag))
            throw new TswapException(KeyringRefusal);

        // Issue #177: the argument list must be exactly a combination of the known flags. Checked
        // before anything else (the reinitialise prompt, any hardware), so a typo such as
        // 'init --tmp' never falls through to a YubiKey initialisation. Brief T11: --secure-enclave
        // needs --with-touch or --no-touch, taken out (and checked) first.
        var usage = $"{ctx.Prefix} init [{YubiKeyFlag}|{Fido2Flag} [{Fido2SlotEnrolment.SerialFlag} <n>]|--tpm|{SecureEnclaveTouchChoice.Flags}] {VaultPasswordChoice.Flags} [--no-recovery|{RecoveryKeyFile.Flag} <file>] [{FolderFlag} <dir>] " +
                    $"(valid flags: {string.Join(", ", KnownFlags)}, {FolderFlag} <dir>, {RecoveryKeyFile.Flag} <file>, {Fido2SlotEnrolment.SerialFlag} <n>, {SecureEnclaveTouchChoice.WithTouch}, " +
                    $"{SecureEnclaveTouchChoice.NoTouch}, {VaultPasswordChoice.PasswordFlag}, {VaultPasswordChoice.NoPasswordFlag}; " +
                    $"{YubiKeyFlag}, {Fido2Flag}, --tpm and --secure-enclave are mutually exclusive, and so are --password and --no-password; " +
                    $"{Fido2SlotEnrolment.SerialFlag} only with {Fido2Flag}, {RecoveryKeyFile.Flag} not with --no-recovery)";
        (args, var newFolder) = SplitValue(args, FolderFlag, usage);
        (args, var recoveryKeyOut) = SplitValue(args, RecoveryKeyFile.Flag, usage);
        (args, var serial) = Fido2SlotEnrolment.SplitSerial(args, usage);
        if (args.Contains(Fido2Flag) && args.Any(a => a is SecureEnclaveTouchChoice.WithTouch or SecureEnclaveTouchChoice.NoTouch))
            throw new UsageException($"{usage}\n{Fido2TouchFlagRefusal}");
        (args, var requirePresence) = SecureEnclaveTouchChoice.Split(args, usage);
        // Brief T17 ruling 15: --password / --no-password (neither: asked on a terminal).
        (args, var passwordFlag) = VaultPasswordChoice.Split(args, usage);
        if (args.Any(a => !KnownFlags.Contains(a)) || args.Distinct().Count() != args.Length)
            throw new UsageException(usage);

        var yubiKey = args.Contains(YubiKeyFlag);
        var fido2 = args.Contains(Fido2Flag);
        var tpm = args.Contains("--tpm");
        var secureEnclave = args.Contains("--secure-enclave");
        var noRecovery = args.Contains("--no-recovery");

        // Several methods at once is the guided flow's job.
        if (new[] { yubiKey, fido2, tpm, secureEnclave }.Count(f => f) > 1 || (serial is not null && !fido2)
            || (recoveryKeyOut is not null && noRecovery))
            throw new UsageException(usage);

        // Brief T11 decision 7: as soon as the flags are valid, before any prompt or write.
        SecureEnclaveTouchChoice.WarnIfNoTouch(c, requirePresence);

        // Guided init: with no slot named, init asks; without a terminal it can't, so it says which
        // flags to use, before any store, refusal or hardware. Both ends: 'tswap init | tee log' would
        // run the interview into the pipe.
        var guided = !yubiKey && !fido2 && !tpm && !secureEnclave;
        if (guided && (c.IsInputRedirected || c.IsOutputRedirected))
            throw new TswapException(NoTerminalRefusal);

        // #253: the recovery key goes to stdout only when that is a terminal; anywhere else it could end up in a log
        // or an agent's context. Refused before any prompt, hardware or write.
        if (c.IsOutputRedirected && !noRecovery && recoveryKeyOut is null)
            throw new TswapException(RecoveryKeyNeedsTerminal);

        var fileStore = ctx.Storage as IFileVaultStore
            ?? throw new TswapException("'init' needs a file-based config.");

        // Checked before anything is printed or any hardware is touched, so a refusal enrols nothing.
        var vaultDir = Path.GetFullPath(newFolder ?? Path.Combine(fileStore.ConfigDir, "vault"));
        var keyFile = recoveryKeyOut is null ? null : RecoveryKeyFile.Check(recoveryKeyOut, vaultDir, fileStore.ConfigDir);
        RefuseExistingVault(ctx, fileStore, vaultDir);

        // FIDO2 plan, task 6: no terminal (the PIN is typed there), or --serial on Windows: refused before any prompt
        // or key call.
        if (fido2)
            Fido2SlotEnrolment.Require(ctx, serial);

        // Brief T74 D5: a 0.3.3 plain pending key is removed first, before the question and the backup.
        LegacyKeySweep.Run(ctx);

        // Ruling 4: any other config.json (a pending 'slot request', say) gets what init always did:
        // ask, back it up. Read through GuidedPrompts so a stray Yubico OTP line is not an answer.
        if (fileStore.Owner.FileExists(fileStore.ConfigFile))
        {
            if (!YesNo.Ask(c.Out.Write, () => GuidedPrompts.ReadAnswer(c), "Already initialised. Reinitialise?", defaultAnswer: null))
                return 0;
            c.Out.WriteLine($"Previous config backed up to: {fileStore.BackupConfig()}");
        }

        // Brief T2 decision 2: --tpm and --secure-enclave make a keyring vault (machine slot +
        // recovery slot unless --no-recovery), as --yubikey does with one YubiKey.
        if (secureEnclave)
            return ExecuteHardwareKeyring(ctx, fileStore, vaultDir, HardwareBackend.SecureEnclave, includeRecovery: !noRecovery, passwordFlag, keyFile, requirePresence: requirePresence!.Value);

        if (tpm)
            return ExecuteHardwareKeyring(ctx, fileStore, vaultDir, HardwareBackend.Tpm, includeRecovery: !noRecovery, passwordFlag, keyFile);

        if (yubiKey)
            return ExecuteKeyring(ctx, fileStore, vaultDir, includeRecovery: !noRecovery, passwordFlag, keyFile);

        if (fido2)
            return ExecuteFido2Keyring(ctx, fileStore, vaultDir, serial, includeRecovery: !noRecovery, passwordFlag, keyFile);

        return GuidedInit.Execute(ctx, fileStore, vaultDir, newFolder, noRecovery, passwordFlag, keyFile);
    }

    /// <summary>
    /// The three ways <c>init</c> never overwrites a vault (owner, hard rule), in this order: a config
    /// belonging to a record vault, wherever its folder is; a classic vault in the config folder; a vault
    /// folder that isn't empty. Run before anything is printed, and by the guided flow again right before
    /// its single write (it waits minutes for keys and answers). Each reads the disk afresh.
    /// </summary>
    internal static void RefuseExistingVault(CommandContext ctx, IFileVaultStore fileStore, string vaultDir)
    {
        // A record-store machine's config points at a shared vault folder; a new init here would
        // replace it (and an empty save would tombstone the shared secrets). Refuse up front.
        // Keyed on the config (fix round 2): a record store's config (Store "records"), or any config.json
        // that names a vault folder (VaultDir), wherever that folder is, is refused before any prompt.
        var recordVaultDir = ctx.Storage is RecordVaultStore shared ? shared.LoadConfig().VaultDir : ConfiguredVaultDir(ctx.Storage);
        if (recordVaultDir is not null)
            throw new TswapException(
                $"This machine's {fileStore.ConfigFile} belongs to a shared record-store vault ({recordVaultDir}). To set up " +
                "a different vault, use another config folder (TSWAP_CONFIG_DIR) or move config.json aside first.");

        // Ruling 4: a classic vault here is converted, never initialised over. "Classic vault" is the
        // definition every command's refusal uses (CommandContext.IsClassicVault).
        if (CommandContext.IsClassicVault(ctx.Storage))
            throw new TswapException(
                $"This config folder holds a classic vault. Convert it with 'sudo {ctx.Prefix} migrate --to-records', or move " +
                "config.json and secrets.json.enc aside to start a new vault.");

        RequireAbsentOrEmpty(ctx, fileStore.Owner, vaultDir);
    }

    /// <summary>
    /// The vault folder a classic store's config.json names (one that has lost its Store field), or null:
    /// such a config still belongs to a record vault, so init must not reinitialise over it.
    /// </summary>
    private static string? ConfiguredVaultDir(IVaultStore store)
    {
        if (store is not IFileVaultStore fileStore || !fileStore.Owner.FileExists(fileStore.ConfigFile))
            return null;
        try
        {
            return store.LoadConfig().VaultDir;
        }
        catch (Exception ex) when (ex is TswapException or System.Text.Json.JsonException or IOException or UnauthorizedAccessException)
        {
            return null; // unreadable: handled by the steps below as before
        }
    }

    /// <summary>Takes <paramref name="flag"/> and its value (<c>--folder &lt;dir&gt;</c>, <c>--recovery-key-out &lt;file&gt;</c>) out of <paramref name="args"/> (at most once, with a value).</summary>
    private static (string[] Remaining, string? Value) SplitValue(string[] args, string flag, string usage)
    {
        var index = Array.IndexOf(args, flag);
        if (index < 0)
            return (args, null);
        if (index + 1 >= args.Length || args[index + 1].StartsWith("--") || args.Count(a => a == flag) > 1)
            throw new UsageException(usage);
        return ([.. args[..index], .. args[(index + 2)..]], args[index + 1]);
    }

    /// <summary>
    /// Ruling 4: a new vault goes into an absent or empty folder only, so <c>init</c> can never mix a
    /// new vault into an existing one (joining a shared folder is <c>init --vault-dir</c>).
    /// </summary>
    internal static void RequireAbsentOrEmpty(CommandContext ctx, DirectoryOwnerMatcher owner, string vaultDir)
    {
        var usable = owner.AsOwner(vaultDir, () =>
            (!Directory.Exists(vaultDir) && !File.Exists(vaultDir))
            || (Directory.Exists(vaultDir) && !Directory.EnumerateFileSystemEntries(vaultDir).Any()));
        if (!usable)
            throw new TswapException(
                $"The vault folder {vaultDir} is not empty. A new vault is created in an absent or empty folder only; to use a " +
                $"folder another machine already shares, run '{ctx.Prefix} init --vault-dir {vaultDir}'.");
    }

    /// <summary>
    /// #253: with <paramref name="keyFile"/>, the recovery key goes to that new file first, so the vault never exists
    /// without its key on disk. The commit point is the first file in the vault folder (the keyring, which holds the
    /// recovery slot): the folder was absent or empty before (<see cref="RequireAbsentOrEmpty"/>), so a failure that
    /// leaves it empty or absent deletes the key file (or names it, if that fails too), and a failure after anything
    /// was written there keeps it and names both, because the key opens what was written. A kill between the key
    /// write and the vault write leaves a key file that opens nothing (accepted: the user deletes it).
    /// </summary>
    internal static void CreateRecordVault(CommandContext ctx, IFileVaultStore fileStore, Config config, string vaultDir,
        VaultPasswordFile? vaultPassword, string? keyFile, byte[]? recoveryKey)
    {
        if (keyFile is null || recoveryKey is null)
        {
            CreateRecordVault(ctx, fileStore, config, vaultDir, vaultPassword);
            return;
        }
        RecoveryKeyFile.Write(fileStore.Owner, keyFile, recoveryKey);
        try
        {
            CreateRecordVault(ctx, fileStore, config, vaultDir, vaultPassword);
        }
        catch (Exception vaultError) when (vaultError is TswapException or IOException or UnauthorizedAccessException)
        {
            if (VaultFolderWritten(fileStore.Owner, vaultDir))
                throw new TswapException(RecoveryKeyFile.KeptAfterPartialVault(keyFile, vaultDir, vaultError.Message));
            if (!RecoveryKeyFile.TryDelete(fileStore.Owner, keyFile))
                throw new TswapException(RecoveryKeyFile.NotDeleted(keyFile, vaultError.Message));
            throw;
        }
    }

    /// <summary>Whether the (absent or empty before) vault folder now holds anything; one that can't be listed counts as written.</summary>
    private static bool VaultFolderWritten(DirectoryOwnerMatcher owner, string vaultDir)
    {
        try
        {
            return owner.AsOwner(vaultDir, () => Directory.Exists(vaultDir) && Directory.EnumerateFileSystemEntries(vaultDir).Any());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TswapException)
        {
            return true;
        }
    }

    /// <summary>
    /// Ruling 4: writes a new record vault. The vault folder first (the keyring and the
    /// <c>record-format</c> marker, through the file layer), then this machine's <c>config.json</c>
    /// pointing at it (machine fields only, a new origin id), so an interrupted init never leaves a
    /// config naming a folder that isn't there.
    /// </summary>
    /// <param name="vaultPassword">Brief T17: the vault's new <c>vault-password</c> file (its first password
    /// slot), written into the folder after the keyring and the marker and before config.json; or null.</param>
    internal static void CreateRecordVault(CommandContext ctx, IFileVaultStore fileStore, Config config, string vaultDir, VaultPasswordFile? vaultPassword = null)
    {
        var machine = config with
        {
            Keyring = null,
            Store = RecordVaultStore.StoreName,
            VaultDir = vaultDir,
            OriginId = RecordVaultStore.NewOriginId(),
        };
        fileStore.Owner.CreateDirectory(fileStore.ConfigDir);
        var folderStore = RecordVaultStore.ForFolder(vaultDir, machine, fileStore.Owner, ctx.Time);
        folderStore.SaveConfig(machine with { Keyring = config.Keyring });
        folderStore.WriteFormatMarker();
        if (vaultPassword is not null)
            folderStore.WriteVaultPassword(vaultPassword);
        // config.json through the record store: atomic, as the folder's owner, and with decision 10's
        // tightening of the config dir and vault folder (one notice), as init has always done.
        new RecordVaultStore(fileStore.ConfigDir, fileStore.Owner, ctx.Time, ctx.Console.Error).SaveConfig(machine);
    }

    /// <summary>
    /// Keyring init on a YubiKey (issue #119; one key per slot since brief T4 decision 4): a
    /// random 256-bit <c>K_v</c> wrapped by <b>one</b> plugged-in YubiKey's slot (<c>k = 1</c>),
    /// plus a recovery slot unless <c>--no-recovery</c>. The slot's <c>KEK_slot</c> comes from
    /// that key's HMAC-SHA1 response to a random per-slot challenge
    /// (<see cref="YubiKeySlotKek"/>); its serial, challenge, salt and touch policy live in the
    /// slot's hardware blob (<see cref="YubiKeySlotBlob"/>), not in config. Config keeps
    /// <c>YubiKeySerials = []</c>, <c>RedundancyXor = ""</c> and no
    /// <c>UnlockChallenge</c>/<c>MasterKeySalt</c>, the convention for non-pair vaults, and
    /// <see cref="Config.Backend"/> stays null (YubiKey). More keys join with <c>slot add
    /// --yubikey</c>, each as its own slot; there are no new pair enrolments.
    ///
    /// <para>No test-mode branch: in test mode <see cref="TestKeyYubiKeyService"/> answers the
    /// challenge, and unlock challenges it again the same way.</para>
    /// </summary>
    private static int ExecuteKeyring(CommandContext ctx, IFileVaultStore fileStore, string vaultDir, bool includeRecovery, bool? passwordFlag, string? keyFile)
    {
        var c = ctx.Console;

        c.Out.WriteLine("\n╔════════════════════════════════════════╗");
        c.Out.WriteLine("║  tswap - Keyring Initialisation        ║");
        c.Out.WriteLine("╚════════════════════════════════════════╝\n");
        c.Out.WriteLine("This vault's master key (K_v) is random and wrapped by one YubiKey's slot");
        c.Out.WriteLine("(k = 1) — see docs/multi-machine.md. Add more keys later, each as its own");
        c.Out.WriteLine($"slot that opens the vault alone: {ctx.Prefix} slot add --yubikey (with sudo, or from an elevated prompt on Windows)\n");

        // Test mode (TSWAP_TEST_KEY, Debug builds only) asks nothing, as its init always did: there is
        // no key to insert, and a test's stdin may never close.
        var testMode = ctx.TestKey is not null;
        // Brief T17 ruling 15: the password is chosen before the key is enrolled (it goes into KEK_slot).
        using var password = NewVaultPassword(ctx, passwordFlag, HardwareBackend.YubiKey);
        c.Out.WriteLine("Insert the YubiKey to enrol and press Enter...");
        if (!c.IsInputRedirected && !testMode)
            c.ReadLine();

        var slotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
        var (blob, kekSlot) = YubiKeySlotEnrolment.Enrol(ctx, slotId, password: password?.Stretched);
        byte[]? recoveryPrivateKey = null;
        try
        {
            c.Out.WriteLine("\nPassword generation entropy source:");
            c.Out.WriteLine("  [1] System RNG  — one YubiKey touch per create (default)");
            c.Out.WriteLine("  [2] YubiKey     — two YubiKey touches per create; hardware-primary, immune to OS RNG compromise");
            c.Out.Write("Choose [1/2, default 1]: ");
            var rngChoice = testMode ? null : c.ReadLine()?.Trim();
            var rngMode = rngChoice == "2" ? RngMode.YubiKey : RngMode.System;

            var backendConfig = new Config(
                YubiKeySerials: [],
                RedundancyXor: "",
                Created: ctx.Time.GetUtcNow().UtcDateTime,
                RequiresTouch: blob.RequiresTouch,
                RngMode: rngMode);

            (var config, var vaultKey, recoveryPrivateKey) = AssembleKeyring(
                kekSlot, backendConfig, includeRecovery, blob.Encode(), slotId, password?.VaultKey, password?.VaultId);

            config = SecurityWarnings.Acknowledge(config); // brief T7 item 5: explained below
            try
            {
                CreateRecordVault(ctx, fileStore, config, vaultDir, password?.File, keyFile, recoveryPrivateKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(vaultKey); // on a failed write too (fix round 1)
            }

            c.Out.WriteLine("\n╔════════════════════════════════════════╗");
            c.Out.WriteLine("║  ✓ INITIALISATION COMPLETE             ║");
            c.Out.WriteLine("╚════════════════════════════════════════╝\n");
            c.Out.WriteLine($"YubiKey Serial: {blob.Serial}");
            c.Out.WriteLine(includeRecovery
                ? "Backend: YubiKey keyring (k = 1, 2 slots: this key + recovery)"
                : "Backend: YubiKey keyring (k = 1, 1 slot: this key only)");
            YubiKeySlotEnrolment.PrintTouchPolicy(c, blob);
            PrintPasswordLine(c, password);
            c.Out.WriteLine($"Entropy mode:    {(rngMode == RngMode.YubiKey ? "YubiKey hardware (two touches per create)" : "System RNG (one touch per create)")}");
            c.Out.WriteLine("\nThis key alone opens the vault. To enrol a spare key as its own slot, plug it in and run:");
            c.Out.WriteLine($"  {ctx.Prefix} slot add --yubikey (with sudo, or from an elevated prompt on Windows)");
            PrintRecoveryKeyBackupWarning(c, ctx.Prefix, recoveryPrivateKey, $"YubiKey {blob.Serial} and every key added later", keyFile);
            PrintVaultFolder(c, fileStore, vaultDir);
            return 0;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kekSlot);
            if (recoveryPrivateKey is not null)
                CryptographicOperations.ZeroMemory(recoveryPrivateKey); // printed or written to the key file by now
        }
    }

    /// <summary>
    /// FIDO2 plan, task 6: <c>init --fido2</c>, a keyring vault whose machine slot is one YubiKey's FIDO2 credential
    /// (<see cref="Fido2SlotEnrolment"/>: make-credential, then one assertion whose output gives <c>KEK_slot</c>),
    /// plus the recovery slot unless <c>--no-recovery</c>. <see cref="Config.Backend"/> is written as YubiKey, not left
    /// null, so tswap 0.2.x reads the slot as needing a newer tswap. The password is chosen first, as
    /// <c>init --yubikey</c> does; the key is chosen like <c>slot add --fido2</c>'s; nothing is written before both
    /// key operations succeeded.
    /// </summary>
    private static int ExecuteFido2Keyring(CommandContext ctx, IFileVaultStore fileStore, string vaultDir, int? serial,
        bool includeRecovery, bool? passwordFlag, string? keyFile)
    {
        var c = ctx.Console;
        var fido2 = Fido2SlotEnrolment.Require(ctx, serial);

        c.Out.WriteLine("\n╔════════════════════════════════════════╗");
        c.Out.WriteLine("║  tswap - FIDO2 Keyring Initialisation  ║");
        c.Out.WriteLine("╚════════════════════════════════════════╝\n");
        c.Out.WriteLine("This vault's master key (K_v) is random and wrapped by one security key's FIDO2 slot");
        c.Out.WriteLine("(k = 1): every unlock asks for the key's FIDO2 PIN and a touch. Add more keys later,");
        c.Out.WriteLine($"each as its own slot that opens the vault alone: {ctx.Prefix} slot add --fido2 (with sudo, or from an elevated prompt on Windows)\n");

        using var password = NewVaultPassword(ctx, passwordFlag, HardwareBackend.YubiKey);
        var key = Fido2SlotEnrolment.ChooseKey(ctx, serial);
        var slotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
        var (blob, kekSlot) = Fido2SlotEnrolment.Enrol(ctx, key, slotId, [], password?.Stretched);
        byte[]? recoveryPrivateKey = null;
        try
        {
            var backendConfig = new Config(
                YubiKeySerials: [],
                RedundancyXor: "",
                Created: ctx.Time.GetUtcNow().UtcDateTime,
                RngMode: RngMode.System,
                Backend: HardwareBackend.YubiKey);

            (var config, var vaultKey, recoveryPrivateKey) = AssembleKeyring(
                kekSlot, backendConfig, includeRecovery, blob.Encode(), slotId, password?.VaultKey, password?.VaultId);
            try
            {
                CreateRecordVault(ctx, fileStore, config, vaultDir, password?.File, keyFile, recoveryPrivateKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(vaultKey);
            }

            var name = Fido2SlotEnrolment.EnrolledName(fido2, key, blob);
            c.Out.WriteLine("\n╔════════════════════════════════════════╗");
            c.Out.WriteLine("║  ✓ INITIALISATION COMPLETE             ║");
            c.Out.WriteLine("╚════════════════════════════════════════╝\n");
            c.Out.WriteLine($"FIDO2 key:      {name}");
            c.Out.WriteLine(includeRecovery
                ? "Backend: FIDO2 keyring (k = 1, 2 slots: this key + recovery)"
                : "Backend: FIDO2 keyring (k = 1, 1 slot: this key only)");
            PrintPasswordLine(c, password);
            Fido2SlotEnrolment.PrintResetWarning(c, name);
            c.Out.WriteLine("\nThis key alone opens the vault. To enrol a spare key as its own slot, plug it in and run:");
            c.Out.WriteLine($"  {ctx.Prefix} slot add --fido2 (with sudo, or from an elevated prompt on Windows)");
            PrintRecoveryKeyBackupWarning(c, ctx.Prefix, recoveryPrivateKey, $"{name} and every key added later", keyFile);
            PrintVaultFolder(c, fileStore, vaultDir);
            return 0;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kekSlot);
            if (recoveryPrivateKey is not null)
                CryptographicOperations.ZeroMemory(recoveryPrivateKey); // printed or written to the key file by now
        }
    }

    /// <summary>Where the new vault went: the shareable folder, and the per-machine config.</summary>
    internal static void PrintVaultFolder(IConsole c, IFileVaultStore fileStore, string vaultDir)
    {
        c.Out.WriteLine($"\nVault folder: {vaultDir} (record format {KeyringFormat.RecordFormatVersion}; to share it, sync this folder, never config.json)");
        c.Out.WriteLine($"Config saved to: {fileStore.ConfigFile}");
    }

    /// <summary>
    /// Brief T6 decision 8: points this machine's config at a vault folder another machine
    /// already shares (a sync folder or a share): a record-store config with this machine's own
    /// new origin id and no slot of its own. It opens with any YubiKey that has a slot in that
    /// folder's keyring, or the recovery key; a TPM / Secure Enclave machine joins with
    /// <c>slot request</c> / <c>approve</c> / <c>accept --vault-dir</c> instead. Nothing in the
    /// folder is written. A previous config.json is backed up; a classic secrets file is moved aside.
    /// </summary>
    private static int ExecuteJoin(CommandContext ctx, string folder)
    {
        var c = ctx.Console;
        if (ctx.Storage is not IFileVaultStore fileStore)
            throw new TswapException("'init --vault-dir' needs a file-based config.");
        var vaultDir = Path.GetFullPath(folder);
        var probe = new Config([], "", ctx.Time.GetUtcNow().UtcDateTime, Store: RecordVaultStore.StoreName, VaultDir: vaultDir, OriginId: RecordVaultStore.NewOriginId());
        var folderStore = RecordVaultStore.ForFolder(vaultDir, probe, fileStore.Owner, ctx.Time);
        if (!fileStore.Owner.FileExists(folderStore.KeyringFile))
            throw new TswapException(
                $"{vaultDir} has no keyring, so it is not a shared vault folder (yet). To make a new shareable vault there, run " +
                $"'{ctx.Prefix} init --folder {vaultDir}' (with --tpm or --secure-enclave for this machine's hardware).");
        var keyring = folderStore.ReadKeyring();
        // Brief T74 D5: a 0.3.3 plain pending key is removed first, before the question and the backup.
        LegacyKeySweep.Run(ctx);

        if (fileStore.Owner.FileExists(fileStore.ConfigFile))
        {
            if (!YesNo.Ask(c.Out.Write, c.ReadLine, "Already initialised. Point this machine at the shared folder instead?", defaultAnswer: null))
                return 0;
            c.Out.WriteLine($"Previous config backed up to: {fileStore.BackupConfig()}");
        }
        // Brief T61 (R-8): the vault id of the keyring just read.
        var config = probe with { RngMode = RngMode.System, VaultId = Convert.ToBase64String(keyring.VaultId) };
        fileStore.Owner.CreateDirectory(fileStore.ConfigDir);
        fileStore.Owner.WriteAtomic(fileStore.ConfigFile, System.Text.Encoding.UTF8.GetBytes(
            System.Text.Json.JsonSerializer.Serialize(config, TswapJsonContext.Default.Config)));
        if (fileStore.Owner.FileExists(fileStore.SecretsFile))
            c.Out.WriteLine($"Previous secrets file moved to: {FileBackup.Move(fileStore.SecretsFile, ctx.Time.GetUtcNow().UtcDateTime, fileStore.Owner)}");

        // FIDO2 plan, task 2: a FIDO2 slot is a YubiKey's too.
        var yubiKeySlots = keyring.Slots.Count(s => s.Kind == SlotKind.Machine && YubiKeySlotKinds.IsYubiKey(s.HwBlob));
        c.Out.WriteLine($"\n✓ This machine now uses the shared vault folder {vaultDir} ({keyring.Slots.Count} slot(s), {yubiKeySlots} of them YubiKeys or other security keys).");
        c.Out.WriteLine("It opens with any YubiKey or security key that has a slot there, or the recovery key. To give this machine's TPM or Secure");
        c.Out.WriteLine($"Enclave its own slot: '{ctx.Prefix} slot request --tpm <file>' here, 'sudo {ctx.Prefix} slot approve' on an enrolled");
        c.Out.WriteLine($"machine, then '{ctx.Prefix} slot accept <approve-file>' here: the slot goes straight into the shared keyring.");
        c.Out.WriteLine($"Config saved to: {fileStore.ConfigFile} (per machine: never sync it; sync only the vault folder).");
        return 0;
    }

    /// <summary>
    /// Displays the recovery slot's private key exactly once (issue #120) — same custody model
    /// as the XOR share block above: tswap never persists this value anywhere (that is the one
    /// hard security invariant of the whole feature), so this call site is the only place it is
    /// ever visible after generation. <paramref name="recoveryPrivateKey"/> is <c>null</c> when
    /// <c>--no-recovery</c> was passed, in which case this prints a short "no recovery slot"
    /// notice instead so the absence of a break-glass option isn't a silent surprise later.
    /// </summary>
    /// <param name="keyFile">#253: the file <c>--recovery-key-out</c> wrote the key to; the key itself is then not printed.</param>
    internal static void PrintRecoveryKeyBackupWarning(IConsole c, string prefix, byte[]? recoveryPrivateKey, string hardware = "every enrolled YubiKey",
        string? keyFile = null)
    {
        if (recoveryPrivateKey is null)
        {
            c.Out.WriteLine($"\nNo recovery slot generated (--no-recovery): losing {hardware}");
            c.Out.WriteLine("means total, unrecoverable vault loss — there is no break-glass option.");
            return;
        }

        c.Out.WriteLine("\n⚠️  CRITICAL: BACKUP RECOVERY PRIVATE KEY NOW\n");
        c.Out.WriteLine($"This is a break-glass credential for total hardware loss ({hardware}");
        if (keyFile is null)
        {
            c.Out.WriteLine("lost or destroyed). tswap never stores it anywhere — display here is");
            c.Out.WriteLine("the only time you will see it. If this backup is lost too, this recovery");
        }
        else
        {
            c.Out.WriteLine("lost or destroyed). tswap never stores it anywhere — the file below is");
            c.Out.WriteLine("its only copy until you move it. If that copy is lost too, this recovery");
        }
        c.Out.WriteLine("option is gone for good; your normal hardware unlock is unaffected either way.");
        c.Out.WriteLine("\nTo use it, pipe it in on stdin, never on the command line: to enrol new hardware, run");
        if (keyFile is null)
            c.Out.WriteLine($"  <command printing the key> | sudo {prefix} recover --yubikey   (or --tpm / --secure-enclave)");
        else if (OperatingSystem.IsWindows())
            c.Out.WriteLine($"  Get-Content -Raw {keyFile} | {prefix} recover --yubikey   (or --tpm; from a PowerShell elevated as the same user)");
        else
            c.Out.WriteLine($"  sudo {prefix} recover --yubikey < {keyFile}   (or --tpm / --secure-enclave)");
        c.Out.WriteLine("or give it to 'slot add --yubikey', 'slot approve' or 'slot merge' with --recovery-key-stdin.");
        if (keyFile is null)
        {
            c.Out.WriteLine("\nRecovery Private Key (base64):");
            c.Out.WriteLine(Convert.ToBase64String(recoveryPrivateKey));
        }
        else
            c.Out.WriteLine($"\nRecovery private key written to {keyFile} (readable by you only). Move it offline now, " +
                            "to one of the places below, and delete it here: tswap keeps no copy.");
        c.Out.WriteLine("\nKeep at least one copy somewhere safe and offline, for example:");
        c.Out.WriteLine("  [ ] a password manager (Bitwarden, 1Password)");
        c.Out.WriteLine("  [ ] a printed copy in a home safe");
        c.Out.WriteLine("  [ ] a second printed copy, kept off-site");
        c.Out.WriteLine("Not in a Git repository or as a plain file in a synced folder: copies there");
        c.Out.WriteLine("spread to clones, mirrors and backups that you can't track or erase.");
    }

    /// <summary>
    /// <b>Legacy pair layout, written by no command since brief T4</b> (<c>init</c> enrols one
    /// key per slot); kept so tests can still build pair keyrings exactly as they
    /// were made. Was: the YubiKey-shaped wrapper shared by both the interactive and test-mode
    /// keyring paths (issue #119, extended by #120; split by #151 into this wrapper, which fills the
    /// YubiKey fields, and the backend-neutral <see cref="AssembleKeyring"/>): generates a random <c>K_v</c> and this machine's X25519 slot keypair
    /// (<see cref="SlotKeyPair.Generate"/>), wraps <c>(K_v || slot private key)</c>
    /// (<see cref="SlotSecretPayload.Encode"/>) under <paramref name="kekSlot"/> via
    /// <see cref="SlotPayloadWrap.Wrap"/>, and assembles the resulting <c>k = 1</c>
    /// <see cref="Keyring"/> plus the <see cref="Config"/> that carries it.
    ///
    /// <para>The returned <see cref="Config"/> still carries the same
    /// <c>YubiKeySerials</c>/<c>RedundancyXor</c>/<c>UnlockChallenge</c>/<c>MasterKeySalt</c>
    /// fields the default flow's config does — so <see cref="VaultUnlocker"/>'s YubiKey backend
    /// recovers this exact <paramref name="kekSlot"/> value again at unlock time, unmodified.
    /// Only <see cref="Config.Keyring"/> being non-null tells <see cref="VaultUnlocker"/> to
    /// treat that recovered value as <c>KEK_slot</c> and unwrap <c>K_v</c>, instead of using it
    /// as the master key directly.</para>
    ///
    /// <para><b>Issue #120:</b> when <paramref name="includeRecovery"/> is <c>true</c> (the
    /// default at the CLI layer; <c>--no-recovery</c> passes <c>false</c>), also generates a
    /// fresh recovery keypair (<see cref="SlotKeyPair.Generate"/>) and appends a
    /// <see cref="SlotKind.Recovery"/> slot wrapping the same <c>vaultKey</c> via
    /// <see cref="RecoverySlotWrap.Wrap"/> — see that type's doc comment for the wrap mechanics
    /// and this issue's PR body for the payload-shape/discriminator/storage judgement calls. The
    /// recovery private key is returned (never included in <see cref="Config"/>, never written
    /// anywhere by this method) so the caller can display it exactly once — <c>internal</c>
    /// rather than <c>private</c> specifically so tests can also drive this method directly to
    /// prove the recovery slot round-trips to the same <c>K_v</c> the machine slot does, without
    /// needing to scrape it back out of CLI console output.</para>
    /// </summary>
    internal static (Config Config, byte[] VaultKey, byte[]? RecoveryPrivateKey) BuildKeyringConfig(
        byte[] kekSlot, List<int> serials, string redundancyXorHex, bool? requiresTouch,
        RngMode rngMode, string unlockChallenge, byte[] masterKeySalt, bool includeRecovery = true, TimeProvider? time = null)
    {
        // The YubiKey backend's own fields, exactly as before the split (issue #151 work item 2):
        // the keyring part below is backend-neutral and only adds Keyring/KeyringSlotId.
        var yubiKeyConfig = new Config(
            serials,
            redundancyXorHex,
            (time ?? TimeProvider.System).GetUtcNow().UtcDateTime,
            requiresTouch,
            rngMode,
            unlockChallenge,
            MasterKeySalt: Convert.ToBase64String(masterKeySalt));

        return AssembleKeyring(kekSlot, yubiKeyConfig, includeRecovery);
    }

    /// <summary>
    /// The backend-neutral half of keyring init (issue #151 work item 2): takes only
    /// <paramref name="kekSlot"/> and a <paramref name="backendConfig"/> the backend has already
    /// filled with its own fields (YubiKey's serials/XOR share/challenge/salt, or a TPM/Secure
    /// Enclave vault's <see cref="Config.Backend"/> with <c>YubiKeySerials = []</c> and
    /// <c>RedundancyXor = ""</c>), and returns that config with <see cref="Config.Keyring"/> and
    /// <see cref="Config.KeyringSlotId"/> added and nothing else changed. Generates a random
    /// <c>K_v</c> and this machine's X25519 slot keypair, wraps <c>(K_v || slot private key)</c>
    /// under <paramref name="kekSlot"/> (<see cref="MachineSlotWrap"/>), adds the recovery slot
    /// when <paramref name="includeRecovery"/> is set (<see cref="RecoverySlotWrap"/>), and
    /// encodes the <c>k = 1</c> keyring. The recovery private key is returned, never stored.
    /// <paramref name="hwBlob"/> (issue #154) is a TPM/Secure Enclave backend's blob for the
    /// machine slot, or a one-key YubiKey slot's <see cref="YubiKeySlotBlob"/> (brief T4); null for
    /// a legacy pair slot. <paramref name="slotId"/> is the machine slot's id when the caller has
    /// already derived <paramref name="kekSlot"/> with it (a one-key YubiKey slot); else random.
    /// </summary>
    /// <para>Brief T17: <paramref name="vaultKey"/> and <paramref name="vaultId"/> are given when the caller
    /// already needed them (a first password slot's <c>vault-password</c> file is keyed to both); else
    /// random. A given <paramref name="vaultKey"/> is copied, so the caller zeroes its own.</para>
    internal static (Config Config, byte[] VaultKey, byte[]? RecoveryPrivateKey) AssembleKeyring(
        byte[] kekSlot, Config backendConfig, bool includeRecovery, byte[]? hwBlob = null, byte[]? slotId = null,
        byte[]? vaultKey = null, byte[]? vaultId = null)
    {
        if (backendConfig.Keyring is not null || backendConfig.KeyringSlotId is not null)
            throw new ArgumentException("The backend's config must not already carry a keyring", nameof(backendConfig));
        if (vaultKey is not null && vaultKey.Length != KeyringFormat.VaultKeySize)
            throw new ArgumentException($"vaultKey must be {KeyringFormat.VaultKeySize} bytes", nameof(vaultKey));
        if (vaultId is not null && vaultId.Length != KeyringFormat.VaultIdSize)
            throw new ArgumentException($"vaultId must be {KeyringFormat.VaultIdSize} bytes", nameof(vaultId));

        vaultKey = vaultKey is null ? RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize) : (byte[])vaultKey.Clone();
        var slotKeyPair = SlotKeyPair.Generate();
        vaultId ??= RandomNumberGenerator.GetBytes(KeyringFormat.VaultIdSize);
        // A one-key YubiKey slot's KEK_slot is derived with its slot id (brief T4), so the caller
        // picks the id first; every other backend lets this method draw it.
        if (slotId is not null && slotId.Length != KeyringFormat.SlotIdSize)
            throw new ArgumentException($"slotId must be {KeyringFormat.SlotIdSize} bytes", nameof(slotId));
        slotId ??= RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
        const byte k = 1;

        // Issue #121: extracted into MachineSlotWrap so 'slot accept' (functionally "the
        // enrolment half of a keyring init" for a second machine) builds its own final slot with
        // the exact same construction, not a re-derived copy.
        Slot machineSlot;
        try
        {
            machineSlot = MachineSlotWrap.Wrap(
                vaultKey, slotKeyPair.PrivateKey, slotKeyPair.PublicKey, slotId, kekSlot,
                KeyringFormat.KeyringFormatVersion, vaultId, k) with
            {
                // Issue #154: a TPM/Secure Enclave backend's blob, or a one-key YubiKey slot's
                // parameters (brief T4), lives in its machine slot. Null for a legacy pair slot.
                HwBlob = hwBlob,
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(slotKeyPair.PrivateKey); // it lives only inside the wrap now
        }

        var slots = new List<Slot> { machineSlot };
        byte[]? recoveryPrivateKey = null;
        if (includeRecovery)
        {
            var recoveryKeyPair = SlotKeyPair.Generate();
            var recoverySlotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
            var (ephemeralPublicKey, recoveryWrapped) = RecoverySlotWrap.Wrap(
                vaultKey, recoveryKeyPair.PublicKey, KeyringFormat.KeyringFormatVersion, vaultId, k, recoverySlotId);
            slots.Add(new Slot(recoverySlotId, ephemeralPublicKey, recoveryWrapped, SlotKind.Recovery));
            recoveryPrivateKey = recoveryKeyPair.PrivateKey;
        }

        var keyring = new TswapCore.Keyring.Keyring(KeyringFormat.KeyringFormatVersion, vaultId, k, slots);

        var config = backendConfig with
        {
            Keyring = Convert.ToBase64String(KeyringCodec.Encode(keyring)),
            // Issue #121: records which of Keyring's slots is this machine's own, so
            // VaultUnlocker can still find it unambiguously once a second machine's slot is
            // appended via 'slot accept' — see Config.KeyringSlotId's doc comment.
            KeyringSlotId = Convert.ToBase64String(slotId),
        };

        return (config, vaultKey, recoveryPrivateKey);
    }

    /// <summary>
    /// Keyring init on this machine's TPM or Secure Enclave (issue #151, brief T2 decision 2):
    /// the backend's enrolment service (<see cref="HardwareServices.Enrolment"/>: real
    /// hardware, or the simulated backend in test mode) generates <c>KEK_slot</c> and its blob;
    /// <see cref="AssembleKeyring"/> wraps a random <c>K_v</c> under it in a machine slot plus,
    /// unless <c>--no-recovery</c>, a recovery slot. One machine, <c>k = 1</c>; more machines join
    /// with <c>slot request/approve/accept</c>.
    ///
    /// <para>The TPM backends are verified against swtpm (Linux) and a VM's virtual TPM
    /// (Windows) and an Intel PTT (#155); see <c>docs/design/hardware-backends.md</c>.</para>
    /// </summary>
    private static int ExecuteHardwareKeyring(
        CommandContext ctx, IFileVaultStore fileStore, string vaultDir, HardwareBackend backend, bool includeRecovery, bool? passwordFlag,
        string? keyFile, bool requirePresence = true)
    {
        var c = ctx.Console;
        // Throws a clear TswapException on an OS without this hardware, before any output.
        var enrolment = HardwareServices.Enrolment(backend, ctx.TestKey, ctx.OwnerScope, requirePresence, ctx.Console.Error);
        var hardware = backend == HardwareBackend.Tpm ? "TPM" : "Secure Enclave";

        c.Out.WriteLine("\n╔════════════════════════════════════════╗");
        c.Out.WriteLine(backend == HardwareBackend.Tpm
            ? "║  tswap - TPM Keyring Initialisation    ║"
            : "║  tswap - Secure Enclave Keyring Init   ║");
        c.Out.WriteLine("╚════════════════════════════════════════╝\n");
        c.Out.WriteLine($"This vault's master key (K_v) is random and wrapped by this machine's {hardware}");
        c.Out.WriteLine("slot (k = 1). Other machines can join later with 'slot request/approve/accept'.\n");
        // Brief T17 ruling 15: chosen before the hardware object is made (the object needs it).
        using var password = NewVaultPassword(ctx, passwordFlag, backend);
        c.Out.WriteLine(backend == HardwareBackend.Tpm
            ? "Sealing a new key to this machine's TPM..."
            : requirePresence
                ? "Creating a Secure Enclave key (unlocking later will prompt for Touch ID / presence)..."
                : "Creating a Secure Enclave key with no presence requirement (--no-touch)...");

        var (kekSlot, hwBlob) = enrolment.Enrol(password?.Stretched);

        // The backend's own fields. YubiKeySerials = [] and RedundancyXor = "" as every
        // non-YubiKey vault has always written (issue #151's note: no on-disk change). The blob
        // goes into the machine slot (issue #154), not into TpmSealedKey/SecureEnclaveWrappedKey,
        // which only single-slot vaults made before keyring vaults use.
        var backendConfig = new Config(
            YubiKeySerials: [],
            RedundancyXor: "",
            Created: ctx.Time.GetUtcNow().UtcDateTime,
            // Brief T11 decision 6: the Secure Enclave key requires presence unless --no-touch (the
            // only record of the key's policy); a TPM key here has no PIN/PCR policy (#133).
            RequiresTouch: backend == HardwareBackend.SecureEnclave && requirePresence,
            RngMode: RngMode.System,
            Backend: backend);

        byte[]? recoveryPrivateKey = null;
        try
        {
            (var config, var vaultKey, recoveryPrivateKey) = AssembleKeyring(
                kekSlot, backendConfig, includeRecovery, hwBlob, vaultKey: password?.VaultKey, vaultId: password?.VaultId);

            try
            {
                CreateRecordVault(ctx, fileStore, config, vaultDir, password?.File, keyFile, recoveryPrivateKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(vaultKey); // on a failed write too (fix round 1)
            }

            c.Out.WriteLine("\n╔════════════════════════════════════════╗");
            c.Out.WriteLine("║  ✓ INITIALISATION COMPLETE             ║");
            c.Out.WriteLine("╚════════════════════════════════════════╝\n");
            c.Out.WriteLine(includeRecovery
                ? $"Backend: {hardware} keyring (k = 1, 2 slots: machine + recovery)"
                : $"Backend: {hardware} keyring (k = 1, 1 slot: machine only)");
            if (backend == HardwareBackend.SecureEnclave)
                c.Out.WriteLine(SecureEnclaveTouchChoice.Summary(requirePresence));
            PrintPasswordLine(c, password);
            PrintVaultFolder(c, fileStore, vaultDir);
            c.Out.WriteLine($"\nThe machine slot's hardware blob in the keyring is meaningless without this machine's");
            c.Out.WriteLine($"physical {hardware}: losing the machine (or clearing its {hardware}) loses that slot.");
            if (backend == HardwareBackend.SecureEnclave)
            {
                // Brief T7 item 8 (#159): said where the user sees it, in proportion (docs/design/hardware-backends.md).
                c.Out.WriteLine("\nNote: the Secure Enclave slot's wrapping (ephemeral ECDH + HKDF-SHA256 + AES-GCM, a hand-rolled");
                c.Out.WriteLine("ECIES equivalent) has been verified for correctness (round-trips, fails cleanly on denial) but");
                c.Out.WriteLine("has not had an independent cryptographic review. See docs/security-model.md#the-secure-enclaves-wrapping-has-not-been-reviewed.");
            }
            PrintRecoveryKeyBackupWarning(c, ctx.Prefix, recoveryPrivateKey, $"this machine's {hardware}", keyFile);
            return 0;
        }
        finally
        {
            if (recoveryPrivateKey is not null)
                CryptographicOperations.ZeroMemory(recoveryPrivateKey); // printed or written to the key file by now
            CryptographicOperations.ZeroMemory(kekSlot); // the slot is wrapped under it by now, or the init failed
        }
    }

    /// <summary>
    /// Brief T17 ruling 15: a new vault's first slot. With a password (<see cref="VaultPasswordChoice.Decide"/>),
    /// <c>K_v</c> and the vault id are drawn here, before enrolment, because the <c>vault-password</c> file is
    /// keyed to both; the password is asked for twice. Null without a password.
    /// </summary>
    /// <param name="guided">Guided init's wording and read of the question (see <see cref="VaultPasswordChoice.Decide"/>); null elsewhere.</param>
    internal static NewPassword? NewVaultPassword(CommandContext ctx, bool? flag, HardwareBackend backend,
        VaultPasswordChoice.GuidedPasswordQuestion? guided = null)
    {
        if (!VaultPasswordChoice.Decide(ctx, flag, backend, guided))
            return null;
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var vaultId = RandomNumberGenerator.GetBytes(KeyringFormat.VaultIdSize);
        try
        {
            var (stretched, file) = VaultPasswordChoice.CreateNew(ctx, vaultKey, vaultId, "init");
            return new NewPassword(stretched, file, vaultKey, vaultId);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(vaultKey);
            throw;
        }
    }

    /// <summary>A new vault's password: the stretched bytes, its file, and the <c>K_v</c> and vault id it is keyed to.</summary>
    internal sealed record NewPassword(StretchedPassword Stretched, VaultPasswordFile File, byte[] VaultKey, byte[] VaultId) : IDisposable
    {
        public void Dispose()
        {
            Stretched.Dispose();
            CryptographicOperations.ZeroMemory(VaultKey);
        }
    }

    private static void PrintPasswordLine(IConsole c, NewPassword? password)
    {
        if (password is not null)
            c.Out.WriteLine("Vault password:  this slot needs it (or a running 'tswap agent') for every unlock");
    }
}
