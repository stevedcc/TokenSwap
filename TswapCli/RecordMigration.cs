using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Keyring;

namespace TswapCli;

/// <summary>Brief T6 item 6 test seams for <see cref="RecordMigration"/>.</summary>
public sealed class RecordMigrationSeams
{
    /// <summary>Changes the read-back secrets before the comparison (forces a mismatch).</summary>
    public Func<SecretsDb, SecretsDb>? TamperReadBack { get; init; }

    /// <summary>Called after steps 1, 3 and 4 with the step number; throwing simulates a crash there.</summary>
    public Action<int>? AfterStep { get; init; }

    /// <summary>Called just before step 3 (the rename) with the step number (fix round 1, A2).</summary>
    public Action<int>? BeforeStep { get; init; }

    /// <summary>Called between the target re-check and the rename itself (fix round 3, item 4).</summary>
    public Action? BeforeRename { get; init; }
}

/// <summary>
/// Brief T6 decision 8: <c>migrate --to-records [--vault-dir &lt;dir&gt;]</c> (sudo) converts a
/// classic vault into the per-secret record store, in an order that leaves a working vault after a
/// crash at any point:
/// <list type="number">
/// <item>unlock; write the keyring and every secret as a record into a new
/// <c>&lt;vault-dir&gt;.tmp-&lt;random&gt;</c> folder next to the target;</item>
/// <item>re-read everything from it and compare (names, values by hash, burned state; for a
/// converted XOR vault also unwrap <c>K_v</c> from every new slot); on a mismatch delete the temp
/// folder, change nothing, and say what differed;</item>
/// <item>rename the temp folder to the vault folder;</item>
/// <item>switch <c>config.json</c> to <c>"Store": "records"</c> (backed up first);</item>
/// <item>only then move <c>secrets.json.enc</c> aside to a timestamped <c>.bak</c>.</item>
/// </list>
/// A plain XOR vault becomes a keyring vault in the same run (owner decision 2026-10-30): <c>K_v</c>
/// stays its derived master key (no secret is re-encrypted for it), a new vault id is minted, every
/// enrolled YubiKey must be plugged in and gets its own one-key slot, and a recovery slot is added
/// and its key shown once. "Already a record store" is decided by <c>config.json</c>'s
/// <c>Store</c> only.
/// </summary>
internal static class RecordMigration
{
    public static int Run(CommandContext ctx, string[] args)
    {
        var usage = $"sudo {ctx.Prefix} migrate --to-records [--vault-dir <dir>]";
        var vaultDirArg = args switch
        {
            ["--to-records"] => null,
            ["--to-records", "--vault-dir", var dir] when !dir.StartsWith("--") => dir,
            ["--vault-dir", var dir, "--to-records"] when !dir.StartsWith("--") => dir,
            _ => throw new UsageException(usage),
        };
        var c = ctx.Console;

        // Decrypts every secret: export's sensitivity class.
        ctx.RequireSudo("migrate --to-records");

        if (ctx.Storage is not IFileVaultStore fileStore)
            throw new TswapException("'migrate --to-records' needs a vault stored in files.");
        var owner = fileStore.Owner;
        var config = ctx.Storage.LoadConfig();

        if (ctx.Storage is RecordVaultStore records)
            return FinishOrRefuse(ctx, records, config);

        var vaultDir = Path.GetFullPath(vaultDirArg ?? Path.Combine(fileStore.ConfigDir, "vault"));
        var parent = Path.GetDirectoryName(vaultDir)
            ?? throw new TswapException($"{vaultDir} can't be a vault folder (it has no parent folder).");

        // Everything that can refuse does so before anything is written, touched or unlocked.
        var plainXor = config.Keyring is null;
        if (config.Keyring is null && config.PendingSlotId is not null)
            throw new TswapException("This machine has a pending 'slot request'; finish it with 'slot accept' before converting.");
        if (plainXor && (config.Backend is not (null or HardwareBackend.YubiKey) || config.TpmSealedKey is not null || config.SecureEnclaveWrappedKey is not null))
            throw new TswapException(
                "This is a single-slot TPM / Secure Enclave vault from before keyring vaults; it can't be converted. Take the secrets " +
                $"out with 'sudo {ctx.Prefix} export <file>', create a new vault in another config folder ('{ctx.Prefix} init --tpm' or " +
                "'--secure-enclave', with TSWAP_CONFIG_DIR set), and import the file there.");
        if (plainXor)
        {
            var pluggedIn = ctx.YubiKeys.ListSerials();
            var missing = config.YubiKeySerials.Where(s => !pluggedIn.Contains(s)).ToList();
            if (missing.Count > 0)
                throw new TswapException(
                    $"Plug in every YubiKey enrolled in this vault: missing {string.Join(", ", missing)}. Each one gets its own " +
                    "slot in the converted vault, so all of them must be present. Nothing was changed.");
            if (config.YubiKeySerials.Count == 0)
                throw new TswapException("This vault's config.json names no YubiKeys; it can't be converted.");
        }
        if (owner.AsOwner(vaultDir, () => Directory.Exists(vaultDir) && Directory.EnumerateFileSystemEntries(vaultDir).Any()))
        {
            // Fix round 3, item 4: a crash between step 3 (rename) and step 4 (config switch) leaves
            // this vault's own converted copy there while config.json still names the classic store.
            var copy = LooksLikeOwnConvertedCopy(owner, vaultDir, config);
            if (copy == ConvertedCopy.SameYubiKeys)
                throw new TswapException(
                    $"The target folder {vaultDir} is not empty: it holds what looks like a converted copy of a vault with the " +
                    "same YubiKeys (perhaps this one, left by an interrupted run before it switched config.json; a plain XOR " +
                    "vault's copy can only be recognised by its keys). Your classic vault is intact and still in use; check " +
                    $"before removing it: for example point a separate config folder at it with 'TSWAP_CONFIG_DIR=<new folder> " +
                    $"{ctx.Prefix} init --vault-dir {vaultDir}' and look at '{ctx.Prefix} names'. Then remove the folder and run " +
                    "this again, or keep it and join it with init --vault-dir.");
            if (copy == ConvertedCopy.ThisVault)
                throw new TswapException(
                    $"The target folder {vaultDir} is not empty: it holds this vault's own converted copy, left by an earlier " +
                    "run that was interrupted before it switched config.json. Your classic vault is intact and still in use. " +
                    $"Either remove that folder and run this again, or, if you want to keep that copy, point this machine at it " +
                    $"with '{ctx.Prefix} init --vault-dir {vaultDir}' (changes made to the classic vault since the interrupted run " +
                    "are not in it).");
            throw new TswapException(
                $"The target folder {vaultDir} is not empty. Pick an empty or new folder with --vault-dir. (To use a vault folder " +
                $"another machine already shares, run '{ctx.Prefix} init --vault-dir <folder>' or 'slot accept ... --vault-dir <folder>' " +
                "instead. If the folder is left over from an interrupted conversion and this vault still opens classically, " +
                "remove the folder and run this again.)");
        }

        RemoveStaleTempFolders(c, owner, vaultDir, parent, ctx.Time);

        var key = ctx.Unlock(config);
        var db = ctx.LoadSecrets(key);

        Keyring keyring;
        byte[]? recoveryPrivateKey = null;
        // Zeroed on every way out from here: a refused read-back or a failed step leaves it as zeroed as a finished run.
        using var recoveryKeyAtEnd = new ZeroedAtEnd("migration recovery key");
        Config newConfig;
        var origin = RecordVaultStore.NewOriginId();
        if (plainXor)
        {
            (keyring, recoveryPrivateKey) = BuildKeyringForXorVault(ctx, config, key);
            recoveryKeyAtEnd.Secret = recoveryPrivateKey;
            newConfig = config with
            {
                YubiKeySerials = [],
                RedundancyXor = null,
                UnlockChallenge = null,
                MasterKeySalt = null,
                KeyringSlotId = null,
            };
            // Brief T7 item 5: the new slots' postures were explained as they were enrolled.
            newConfig = SecurityWarnings.Acknowledge(newConfig with { Keyring = Convert.ToBase64String(KeyringCodec.Encode(keyring)) });
        }
        else
        {
            keyring = SlotCommand.DecodeKeyringOrCorrupt(config);
            newConfig = config;
        }
        newConfig = newConfig with { Keyring = null, Store = RecordVaultStore.StoreName, VaultDir = vaultDir, OriginId = origin, LastHlc = null };

        // Step 1: everything into a temp folder next to the target.
        owner.CreateDirectory(parent);
        var tempDir = $"{vaultDir}.tmp-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))}";
        owner.CreateDirectory(tempDir);
        // A failure from here to step 3 leaves the temp folder behind, as a crash would; the classic
        // vault is untouched, and the next run removes the folder (with a notice).
        var temp = RecordVaultStore.ForFolder(tempDir, newConfig, owner, ctx.Time);
        temp.SaveConfig(newConfig with { Keyring = Convert.ToBase64String(KeyringCodec.Encode(keyring)) });
        // Brief T16-S1 (ruling 3): a new record vault starts in record format 3. The marker goes into
        // the temp folder first, so the snapshot is written in format 3 and the rename carries it.
        temp.WriteFormatMarker();
        var lastHlc = temp.WriteSnapshot(db, key);
        ctx.MigrationSeams?.AfterStep?.Invoke(1);

        // Step 2: read it all back and compare.
        List<string> notes = [];
        var problems = Verify(ctx, tempDir, newConfig, owner, keyring, db, key, recoveryPrivateKey, plainXor, notes);
        if (problems.Count > 0)
        {
            owner.DeleteDirectory(tempDir);
            throw new TswapException(
                "The converted copy did not read back the same, so nothing was changed (the temp folder was removed):\n" +
                string.Join("\n", problems.Select(p => "  " + p)));
        }

        // Fix round 1 (A4): the recovery key of a converted XOR vault is shown now, after the
        // verification and before the config switch, so a crash later can't lose it unseen.
        if (plainXor)
        {
            foreach (var note in notes)
                c.Out.WriteLine(note);
            c.Out.WriteLine("\nThe converted copy checked out. Its recovery slot opens the vault without any YubiKey:");
            InitCommand.PrintRecoveryKeyBackupWarning(c, ctx.Prefix, recoveryPrivateKey, "every enrolled YubiKey");
        }
        recoveryKeyAtEnd.Dispose(); // shown above; nothing below uses it

        // Step 3: the temp folder becomes the vault folder. The target is checked again right
        // before the rename and never deleted recursively (fix round 1, A2): absent -> rename; an
        // empty folder -> a non-recursive delete, then rename; anything else -> refuse.
        ctx.MigrationSeams?.BeforeStep?.Invoke(3);
        var target = owner.AsOwner(vaultDir, () => !Directory.Exists(vaultDir) && !File.Exists(vaultDir) ? "absent"
            : Directory.Exists(vaultDir) && new DirectoryInfo(vaultDir).LinkTarget is null && !Directory.EnumerateFileSystemEntries(vaultDir).Any() ? "empty"
            : "occupied");
        try
        {
            if (target == "empty")
                owner.DeleteEmptyDirectory(vaultDir);
            else if (target == "occupied")
                throw new IOException("occupied");
        }
        catch (IOException)
        {
            owner.DeleteDirectory(tempDir);
            throw new TswapException(
                $"The target folder {vaultDir} is not empty any more (something was put there while converting). Nothing was " +
                "changed; the temp folder was removed. Pick an empty folder and run this again.");
        }
        ctx.MigrationSeams?.BeforeRename?.Invoke();
        try
        {
            owner.Move(tempDir, vaultDir);
        }
        catch (IOException)
        {
            // Fix round 3, item 4: the target appeared between the check and the rename.
            // Fix round 4, item 7: a temp folder that can't be removed still gives this reason.
            var tempNote = "the temp folder was removed";
            try
            {
                owner.DeleteDirectory(tempDir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                tempNote = $"the temp folder {tempDir} could not be removed ({ex.Message}); remove it by hand";
            }
            throw new TswapException(
                $"The target folder {vaultDir} is not empty any more (something was put there while converting). Nothing was " +
                $"changed; {tempNote}. Pick an empty folder and run this again.");
        }
        ctx.MigrationSeams?.AfterStep?.Invoke(3);

        // Step 4: config.json names the record store (its keyring now lives in the vault folder).
        var configBackup = fileStore.BackupConfig();
        // Brief T61 (R-8): the vault id, so this machine's seen files are keyed and no upgrade notice shows.
        newConfig = newConfig with { LastHlc = lastHlc.ToString(), VaultId = Convert.ToBase64String(keyring.VaultId) };
        owner.WriteAtomic(fileStore.ConfigFile, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(newConfig, TswapJsonContext.Default.Config)));
        ctx.MigrationSeams?.AfterStep?.Invoke(4);

        // Step 5: only now the classic file goes aside.
        var secretsBackup = owner.FileExists(fileStore.SecretsFile) ? FileBackup.Move(fileStore.SecretsFile, ctx.Time.GetUtcNow().UtcDateTime, owner) : null;

        c.Out.WriteLine($"\n✓ Converted to the record store: {db.Secrets.Count} secret(s), one file each.");
        c.Out.WriteLine($"Vault folder (share this one, never config.json): {vaultDir}");
        c.Out.WriteLine($"Previous config backed up to: {configBackup}");
        if (secretsBackup is not null)
            c.Out.WriteLine($"Previous secrets file moved to: {secretsBackup}");
        if (plainXor)
        {
            c.Out.WriteLine("\nThis vault is now a keyring vault: each YubiKey has its own slot and opens it alone; the XOR share is");
            c.Out.WriteLine("no longer used (it stays in the config backup above). The recovery key was shown above.");
            PrintBackupsStillGiveTheKey(c, secretsBackup is not null);
        }
        return 0;
    }

    /// <summary>
    /// What a converted plain XOR vault's backups still are: the vault keeps its derived key, so the config backup (it has
    /// the XOR share) gives that key with either original YubiKey, and the old secrets file opens with it.
    /// </summary>
    private static void PrintBackupsStillGiveTheKey(IConsole c, bool secretsFileMoved)
    {
        c.Out.WriteLine("The converted vault keeps its key. With either YubiKey, the config backup still gives that key, whatever");
        c.Out.WriteLine(secretsFileMoved
            ? "slots or vault password are added later, and the old secrets file opens with it. Once you have checked"
            : "slots or vault password are added later. Once you have checked");
        c.Out.WriteLine(secretsFileMoved
            ? "the converted vault, delete both or lock them away."
            : "the converted vault, delete it or lock it away.");
    }

    /// <summary>
    /// <c>config.json</c> already names the record store: finish an interrupted step 5 (the classic
    /// file still beside it) or refuse.
    /// </summary>
    private static int FinishOrRefuse(CommandContext ctx, RecordVaultStore records, Config config)
    {
        if (records.Owner.FileExists(records.SecretsFile))
        {
            var backup = FileBackup.Move(records.SecretsFile, ctx.Time.GetUtcNow().UtcDateTime, records.Owner);
            ctx.Console.Out.WriteLine(
                $"This vault was already converted, but an interrupted run left the classic secrets file behind; it was moved to: {backup}");
            // The interrupted run never reached its closing note. Only a converted XOR vault's backups give its key; the
            // switched config no longer says which kind this was, so the note is conditional in its wording.
            ctx.Console.Out.WriteLine("If this vault was a two-YubiKey XOR vault before the conversion:");
            PrintBackupsStillGiveTheKey(ctx.Console, secretsFileMoved: true);
            return 0;
        }
        throw new TswapException($"This vault is already a record store (vault folder: {config.VaultDir}). Nothing to convert.");
    }

    /// <summary>What a non-empty target folder's keyring says about where it came from.</summary>
    internal enum ConvertedCopy
    {
        /// <summary>Not recognised.</summary>
        None,

        /// <summary>This keyring vault's own vault id: certainly this vault.</summary>
        ThisVault,

        /// <summary>A plain XOR vault's conversion: same YubiKeys plus a recovery slot (a guess).</summary>
        SameYubiKeys,
    }

    /// <summary>
    /// Fix round 3, item 4 / round 4, item 6: whether <paramref name="vaultDir"/>'s keyring looks
    /// like this vault converted. A keyring vault is recognised by its own vault id (certain). A
    /// plain XOR vault's conversion mints a new vault id, so it can only be matched by one YubiKey
    /// slot per enrolled serial plus a recovery slot, which another XOR vault on the same keys also
    /// matches: <see cref="ConvertedCopy.SameYubiKeys"/>.
    /// </summary>
    internal static ConvertedCopy LooksLikeOwnConvertedCopy(DirectoryOwnerMatcher owner, string vaultDir, Config config)
    {
        try
        {
            var keyringPath = Path.Combine(vaultDir, RecordVaultStore.KeyringFileName);
            if (!owner.FileExists(keyringPath))
                return ConvertedCopy.None;
            var there = KeyringCodec.Decode(owner.ReadAllBytes(keyringPath));
            if (config.Keyring is not null)
                return there.VaultId.AsSpan().SequenceEqual(SlotCommand.DecodeKeyringOrCorrupt(config).VaultId)
                    ? ConvertedCopy.ThisVault
                    : ConvertedCopy.None;
            // FIDO2 plan, task 2: only the OTP slots are compared (a FIDO2 slot added later is not the conversion's).
            List<int> serials = [];
            foreach (var slot in there.Slots)
            {
                switch (YubiKeySlotKinds.Classify(slot.HwBlob))
                {
                    case YubiKeySlotKind.Otp(var blob):
                        serials.Add(blob.Serial);
                        break;
                    case YubiKeySlotKind.NeedsNewerTswap(var error):
                        throw new TswapException(error);
                    case YubiKeySlotKind.Corrupt(var error):
                        throw new TswapException(error);
                }
            }
            serials.Sort();
            return serials.Count > 0 && serials.SequenceEqual(config.YubiKeySerials.Distinct().Order())
                && there.Slots.Any(s => s.Kind == SlotKind.Recovery)
                ? ConvertedCopy.SameYubiKeys
                : ConvertedCopy.None;
        }
        catch (Exception ex) when (ex is TswapException or IOException or UnauthorizedAccessException)
        {
            return ConvertedCopy.None;
        }
    }

    private static void RemoveStaleTempFolders(IConsole c, DirectoryOwnerMatcher owner, string vaultDir, string parent, TimeProvider time)
    {
        var stales = owner.AsOwner(parent, () => Directory.Exists(parent)
            ? Directory.GetDirectories(parent, Path.GetFileName(vaultDir) + ".tmp-*")
            : []);
        // Fix round 1 (A2): only a folder untouched for an hour is taken as a crash's leftover; a
        // younger one may belong to a conversion that is still running.
        var cutoff = time.GetUtcNow().UtcDateTime.AddHours(-1);
        var young = stales.Where(s => owner.AsOwner(s, () => Directory.GetLastWriteTimeUtc(s)) > cutoff).ToList();
        if (young.Count > 0)
            throw new TswapException(
                $"{string.Join(", ", young)} was changed less than an hour ago: another migration may be running. Nothing was " +
                "changed. If no other conversion is running, remove that folder (or wait an hour) and run this again.");
        foreach (var stale in stales)
        {
            owner.DeleteDirectory(stale);
            c.Out.WriteLine($"Removed a temp folder left by an interrupted conversion: {stale}");
        }
    }

    /// <summary>
    /// The keyring a plain XOR vault becomes: a new vault id, one one-key slot per enrolled YubiKey
    /// (T4's construction, touch as each key is configured) and a recovery slot, all wrapping
    /// <paramref name="masterKey"/> as <c>K_v</c>.
    /// </summary>
    private static (Keyring Keyring, byte[] RecoveryPrivateKey) BuildKeyringForXorVault(CommandContext ctx, Config config, byte[] masterKey)
    {
        const byte k = 1;
        var vaultId = RandomNumberGenerator.GetBytes(KeyringFormat.VaultIdSize);
        List<Slot> slots = [];
        foreach (var serial in config.YubiKeySerials.Distinct())
        {
            var slotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
            var (blob, kekSlot) = YubiKeySlotEnrolment.EnrolSerial(ctx, slotId, serial);
            YubiKeySlotEnrolment.PrintTouchPolicy(ctx.Console, blob); // brief T7 item 5: acknowledged by the caller
            try
            {
                var keyPair = SlotKeyPair.Generate();
                try
                {
                    slots.Add(MachineSlotWrap.Wrap(masterKey, keyPair.PrivateKey, keyPair.PublicKey, slotId, kekSlot,
                        KeyringFormat.KeyringFormatVersion, vaultId, k) with { HwBlob = blob.Encode() });
                }
                finally
                {
                    ReleasedSecrets.Zero("new slot private key", keyPair.PrivateKey); // it lives only inside the wrap now
                }
            }
            finally
            {
                ReleasedSecrets.Zero("new slot KEK_slot", kekSlot);
            }
        }
        var recoverySlotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
        var (recoveryPrivateKey, ephemeralPublicKey, wrapped) = RecoverySlotWrap.WrapToNewKey(
            masterKey, KeyringFormat.KeyringFormatVersion, vaultId, k, recoverySlotId);
        slots.Add(new Slot(recoverySlotId, ephemeralPublicKey, wrapped, SlotKind.Recovery));
        return (new Keyring(KeyringFormat.KeyringFormatVersion, vaultId, k, slots), recoveryPrivateKey);
    }

    /// <summary>Unix ms of a stored time (records keep millisecond precision).</summary>
    private static long Ms(DateTime time) =>
        new DateTimeOffset(time.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(time, DateTimeKind.Utc) : time.ToUniversalTime()).ToUnixTimeMilliseconds();

    /// <summary>Step 2: what differs between the temp folder and the classic vault (empty: nothing).</summary>
    private static List<string> Verify(
        CommandContext ctx, string tempDir, Config newConfig, DirectoryOwnerMatcher owner, Keyring keyring,
        SecretsDb expected, byte[] key, byte[]? recoveryPrivateKey, bool checkSlots, List<string> notes)
    {
        List<string> problems = [];
        var reader = RecordVaultStore.ForFolder(tempDir, newConfig, owner, ctx.Time);
        var warnings = new StringWriter();
        var readKeyring = reader.ReadKeyring();
        if (!KeyringCodec.Encode(readKeyring).AsSpan().SequenceEqual(KeyringCodec.Encode(keyring)))
            problems.Add("the keyring file differs from the keyring written");
        var actual = reader.LoadSecrets(key, warnings);
        if (ctx.MigrationSeams?.TamperReadBack is { } tamper)
            actual = tamper(actual);
        if (warnings.ToString().Length > 0)
            problems.Add("reading the records back gave warnings: " + warnings.ToString().Trim());

        foreach (var name in expected.Secrets.Keys.Except(actual.Secrets.Keys).Order(StringComparer.Ordinal))
            problems.Add($"'{Validation.Printable(name)}' is missing");
        foreach (var name in actual.Secrets.Keys.Except(expected.Secrets.Keys).Order(StringComparer.Ordinal))
            problems.Add($"'{Validation.Printable(name)}' appeared from nowhere");
        foreach (var (name, secret) in expected.Secrets.OrderBy(kv => kv.Key, StringComparer.Ordinal))
        {
            if (!actual.Secrets.TryGetValue(name, out var got))
                continue;
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(secret.Value)), SHA256.HashData(Encoding.UTF8.GetBytes(got.Value))))
                problems.Add($"'{Validation.Printable(name)}' has a different value");
            if ((secret.BurnedAt is not null) != (got.BurnedAt is not null) || secret.BurnReason != got.BurnReason
                || (secret.BurnedAt is { } burned && got.BurnedAt is { } gotBurned && Ms(burned) != Ms(gotBurned)))
                problems.Add($"'{Validation.Printable(name)}' has a different burned state");
            if (Ms(secret.Created) != Ms(got.Created))
                problems.Add($"'{Validation.Printable(name)}' has a different creation time");
        }

        if (checkSlots)
        {
            var slots = CheckSlots(ctx.YubiKeys, readKeyring, key, recoveryPrivateKey);
            problems.AddRange(slots.Problems);
            notes.AddRange(slots.Notes);
        }
        return problems;
    }

    /// <summary>What <see cref="CheckSlots"/> found: slots that failed (<see cref="Problems"/>) and slots it didn't check (<see cref="Notes"/>).</summary>
    internal sealed record SlotCheck(List<string> Problems, List<string> Notes);

    /// <summary>
    /// Step 2 for a converted XOR vault: every slot of <paramref name="keyring"/> must unwrap <paramref name="key"/>. A
    /// FIDO2 slot is not checked (it needs the key's PIN and a touch) and is not a failure: it is named in
    /// <see cref="SlotCheck.Notes"/>, and so is a check that opened no slot at all (FIDO2 plan, task 2).
    /// </summary>
    internal static SlotCheck CheckSlots(TswapCore.Vault.IYubiKeyService yubiKeys, Keyring keyring, byte[] key, byte[]? recoveryPrivateKey)
    {
        List<string> problems = [];
        List<string> notes = [];
        var opened = 0;
        foreach (var slot in keyring.Slots)
        {
            var kind = slot.Kind == SlotKind.Recovery ? null : YubiKeySlotKinds.Classify(slot.HwBlob);
            if (kind is YubiKeySlotKind.Fido2)
            {
                notes.Add($"Slot {ShortId.Of(slot.SlotId)} (FIDO2): not checked here (needs the key's PIN and a touch).");
                continue;
            }
            byte[] unwrapped;
            try
            {
                if (slot.Kind == SlotKind.Recovery)
                {
                    unwrapped = RecoveryKeyUnlock.Unlock(keyring with { Slots = [slot] }, recoveryPrivateKey!);
                }
                else
                {
                    var blob = kind switch
                    {
                        YubiKeySlotKind.Otp(var otp) => otp,
                        YubiKeySlotKind.NeedsNewerTswap(var error) => throw new TswapException(error),
                        YubiKeySlotKind.Corrupt(var error) => throw new TswapException(error),
                        _ => throw new TswapException("it is not a YubiKey or recovery slot"),
                    };
                    var kekSlot = YubiKeySlotKek.Recover(yubiKeys, blob, slot.SlotId);
                    try
                    {
                        var payload = SlotPayloadWrap.Unwrap(slot.Wrapped, kekSlot, keyring.FormatVersion, keyring.VaultId, keyring.K, slot.SlotId);
                        try
                        {
                            var (vaultKey, slotPrivateKey) = SlotSecretPayload.Decode(payload);
                            CryptographicOperations.ZeroMemory(slotPrivateKey);
                            unwrapped = vaultKey;
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(payload);
                        }
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(kekSlot);
                    }
                }
            }
            catch (Exception ex) when (ex is TswapException or CryptographicException)
            {
                problems.Add($"slot {ShortId.Of(slot.SlotId)} does not open: {ex.Message}");
                continue;
            }
            if (!CryptographicOperations.FixedTimeEquals(unwrapped, key))
                problems.Add($"slot {ShortId.Of(slot.SlotId)} opens to a different key");
            else
                opened++;
            CryptographicOperations.ZeroMemory(unwrapped);
        }
        if (opened == 0 && problems.Count == 0)
            notes.Add("No slot was opened here, so nothing here was checked.");
        return new(problems, notes);
    }
}
