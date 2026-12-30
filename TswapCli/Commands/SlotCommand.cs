using System.Security.Cryptography;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using TswapCore.Vault.Fido2;
using TswapCore.VaultPassword;

namespace TswapCli.Commands;

/// <summary>
/// Hand-carried multi-machine enrolment (issues #121/#122, <c>docs/design/multi-machine-keying.md</c>
/// §Hand-carried enrolment): three subcommands, all dispatched through this one
/// <see cref="ICliCommand"/> — <c>slot request</c> (on the new, not-yet-enrolled machine),
/// <c>slot approve</c> (on an already-enrolled machine), and <c>slot accept</c> (back on the new
/// machine). No network protocol: the user physically moves the two files themselves (scp, USB,
/// paste into a terminal) — see <see cref="SlotRequestFile"/>/<see cref="SlotApproveFile"/> for
/// the exact shape of what gets carried.
///
/// <para><b>One command, not three (judgement call #1).</b> <see cref="CommandRegistry"/>
/// dispatches on a single top-level token (<c>args[0]</c>) with no multi-word/hyphenated-
/// subcommand precedent elsewhere in this codebase — <c>InitCommand</c> already inspects its own
/// <c>args</c> internally to choose between <c>--secure-enclave</c>/<c>--tpm</c>/<c>--yubikey</c>,
/// which is the same shape this type follows, keyed on a subcommand word
/// (<c>request</c>/<c>approve</c>/<c>accept</c>) instead of a flag.</para>
///
/// <para><b><c>approve</c> is sudo-gated; <c>request</c>/<c>accept</c> are not (corrected after
/// security review).</b> The original judgement call here reasoned that <c>slot approve</c>'s
/// output carries a wrapped <c>K_v</c>, not any named secret's plaintext, and so didn't need
/// sudo — that was wrong: unlike a keyring <c>init</c>'s XOR share/recovery private key (which are
/// only ever useful together with hardware nobody but this machine's operator possesses),
/// <c>approve</c>'s output file, given only an attacker-suppliable request file, is a
/// self-contained artifact that decrypts the *existing* vault's <c>K_v</c> for whoever holds the
/// matching private key — exactly the same sensitivity class as <see cref="ExportCommand"/>, which
/// is <c>RequiresSudo</c> for precisely this reason. <c>slot approve</c> therefore calls
/// <c>ctx.RequireSudo("slot approve")</c> as the first thing it does, before reading the request
/// file or unlocking anything. <c>slot request</c>/<c>accept</c> remain non-sudo: they run on a
/// machine with no existing usable vault (mirroring <c>init</c>) and never touch an *existing*
/// vault's secrets — see <see cref="RequiresSudo"/>'s doc comment for how that mixed reality maps
/// onto this type's single <c>RequiresSudo</c> flag.</para>
///
/// <para><b>Over SSH (briefs T27, T28).</b> <c>slot enrol --via</c> (<c>SlotEnrol.cs</c>) runs request and accept here
/// and approve and merge on the host. Brief T28 adds <c>slot stage &lt;id&gt; put|get|clean</c> (<c>SlotStage.cs</c>), no
/// sudo and refused under a sudo escalation, which moves the enrolment files between an SSH session and the host's
/// staging folder, and <c>--staged &lt;id&gt; --expect &lt;sha256&gt;</c> on approve and merge, which read the staged file
/// once and refuse it unless its SHA-256 is the one given; <c>RequireSudo</c> still comes first after argument parsing.</para>
/// </summary>
public sealed partial class SlotCommand : ICliCommand
{
    public string Name => "slot";
    public string HelpUsage => $"{Forms} (approve, merge and add take --recovery-key-stdin)";

    /// <summary>The subcommand forms, shared by the help line and the no-argument usage so the two can't drift.</summary>
    private static string Forms =>
        $"slot request [--tpm|{SecureEnclaveTouchChoice.Flags}] {VaultPasswordChoice.Flags} [--vault-dir <folder>] <file> | slot approve <request-file> <approve-file> | slot approve - - | {StagedApproveForm} | slot accept <file> [--receipt <file>] [--vault-dir <shared folder>] | slot merge <receipt> [--yes] | slot merge - | {StagedMergeForm} | {EnrolForm} | {StageForm} | slot add --tpm {VaultPasswordChoice.Flags} | slot add {SecureEnclaveTouchChoice.Flags} {VaultPasswordChoice.Flags} | slot add --fido2 [--serial <n>] | slot add --yubikey";
    public string Description => "Enrol another machine into a keyring vault via hand-carried files (request, approve, accept, merge), or in one command run on the new machine over SSH (slot enrol --via <user@host>: request and accept there, approve and merge on the machine that opens the vault, under its sudo on a terminal of their own, so sudo and the vault may ask for a password there; it needs a terminal here, and --batch runs it without one, under sudo -n with no prompt on the host; --remote-tswap names tswap's path there, --no-remote-sudo drops sudo, --fresh starts a new enrolment instead of continuing a kept one; for a person, never an agent), or add this machine's TPM or Secure Enclave (--tpm, --secure-enclave with --with-touch or --no-touch; it then opens the vault on this machine) or a plugged-in YubiKey or other security key to this machine's keyring as its own slot (--yubikey: a YubiKey's OTP challenge-response; --fido2: a FIDO2 credential on a key of any brand, its PIN and a touch on every unlock, read at the terminal; --serial picks a YubiKey by its serial on Linux and macOS); slot request --secure-enclave and slot add --secure-enclave need --with-touch (Touch ID or password on every unlock) or --no-touch (no prompt; read its warning). A '-' file is stdin or stdout: slot approve - - reads the request from stdin and writes the approve file to stdout (every other line goes to stderr), as do slot approve - <approve-file> and slot approve <request-file> - for one of the two, and slot merge - reads the receipt from stdin. slot stage <id> put|get|clean (no sudo, refused under sudo; run by slot enrol) moves the enrolment files between an SSH session and the host's staging folder (<config dir>/enrol-staged/<id>), and slot approve --staged <id> --expect <sha256-hex> and slot merge --staged <id> --expect <sha256-hex> read the staged file, refusing one whose SHA-256 isn't the one given";

    /// <summary>
    /// <c>true</c> even though only <c>approve</c> actually calls <c>ctx.RequireSudo</c>
    /// (security-review correction: <c>approve</c> unlocks an *existing* vault and produces a
    /// vault-decrypting artifact — the same category export/get gate — while <c>request</c>/
    /// <c>accept</c> genuinely don't touch an existing vault's secrets and would be fine as
    /// non-sudo on their own). <see cref="ICliCommand.RequiresSudo"/> is a single per-command
    /// flag with no "sometimes sudo" precedent in this codebase, and <see cref="CommandRegistry"/>
    /// only ever reads it to bucket a command onto the help screen — so erring toward
    /// <c>true</c> here costs nothing at runtime (the real enforcement is the
    /// <c>ctx.RequireSudo("slot approve")</c> call inside <see cref="ExecuteApprove"/>) while
    /// correctly flagging to humans and AI agents reading `--help`/AGENTS.md that `slot` touches
    /// the sudo boundary, rather than under-representing it as fully agent-safe.
    /// </summary>
    public bool RequiresSudo => true;

    public int Execute(CommandContext ctx, string[] args)
    {
        if (args is [])
            throw new UsageException(Usage(ctx));

        var sub = args[0].ToLowerInvariant();
        var rest = args.Skip(1).ToArray();

        return sub switch
        {
            "request" => ExecuteRequest(ctx, rest),
            "approve" => ExecuteApprove(ctx, rest),
            "accept" => ExecuteAccept(ctx, rest),
            "add" => ExecuteAdd(ctx, rest),
            "merge" => ExecuteMerge(ctx, rest),
            "enrol" => ExecuteEnrol(ctx, rest),
            // Brief T33 (#254): the US spelling is a synonym, so typing it isn't refused; help, the docs and the prompt name only enrol.
            "enroll" => ExecuteEnrol(ctx, rest),
            "stage" => ExecuteStage(ctx, rest),
            _ => throw new UsageException(Usage(ctx)),
        };
    }

    private static string Usage(CommandContext ctx) => $"{ctx.Prefix} " + Forms.Replace(" | ", $" | {ctx.Prefix} ");

    // --- slot request (runs on the new, not-yet-enrolled machine) ---

    /// <summary>
    /// Enrols <b>one</b> plugged-in YubiKey for this machine's future slot (brief T4 decision 6;
    /// before T4 this ran the two-key pair dance): a random slot id and X25519 keypair, and the
    /// key's <see cref="YubiKeySlotBlob"/> (fresh challenge and salt, its touch policy). The key is
    /// challenged now, so a key without slot 2 configured fails here rather than at accept. Saves a
    /// pending <see cref="Config"/> (no pair fields: <c>YubiKeySerials = []</c>,
    /// <c>RedundancyXor = ""</c>) holding the slot id, the public key, the blob and (brief T74) the private key sealed
    /// under the finished slot's own <c>KEK_slot</c> with the request's window, in
    /// <see cref="Config.PendingSlotId"/>/<see cref="Config.PendingSlotPublicKey"/>/<see cref="Config.PendingSlotHwBlob"/>/
    /// <see cref="Config.PendingSlotSealedKey"/>/<see cref="Config.PendingRequestCreatedAt"/>/
    /// <see cref="Config.PendingRequestValidForSeconds"/> until <c>slot accept</c> finalises things, and writes the
    /// request file (format version 3, the same window) with the blob. No secrets
    /// vault is created here: there is nothing to encrypt yet, and <see cref="VaultUnlocker"/>'s
    /// pending-enrolment guard refuses ordinary use of this config until <c>slot accept</c> runs.
    /// No test-mode branch: in test mode <see cref="TestKeyYubiKeyService"/> answers the challenge.
    /// </summary>
    private static int ExecuteRequest(CommandContext ctx, string[] args, RequestHooks? hooks = null)
    {
        // Brief T5 decision 2: --tpm / --secure-enclave enrol this machine's own hardware
        // instead of a YubiKey (no flag: the one-YubiKey request, unchanged). Checked before any
        // prompt, hardware or write.
        // Brief T11: --secure-enclave needs --with-touch or --no-touch, taken out (and checked) first.
        var usage = $"{ctx.Prefix} slot request [--tpm|{SecureEnclaveTouchChoice.Flags}] {VaultPasswordChoice.Flags} [--vault-dir <folder>] <file> " +
                    "(--tpm and --secure-enclave are mutually exclusive; --vault-dir, the shared vault folder, goes with --password)";
        (args, var requirePresence) = SecureEnclaveTouchChoice.Split(args, usage);
        // Brief T17 ruling 16: --password reads the vault folder's vault-password file (--vault-dir, or the
        // folder of this machine's existing config).
        (args, var passwordFlag) = VaultPasswordChoice.Split(args, usage);
        string? passwordFolder = null;
        var folderIndex = Array.IndexOf(args, "--vault-dir");
        if (folderIndex >= 0)
        {
            if (passwordFlag != true || folderIndex + 1 >= args.Length || args[folderIndex + 1].StartsWith("--")
                || args.Count(a => a == "--vault-dir") > 1)
                throw new UsageException(usage);
            passwordFolder = args[folderIndex + 1];
            args = [.. args[..folderIndex], .. args[(folderIndex + 2)..]];
        }
        var flags = args.Where(a => a.StartsWith("--")).ToArray();
        var positional = args.Where(a => !a.StartsWith("--")).ToArray();
        // Brief T27: 'slot enrol' names no file; the path is made from the slot id (hooks.PathFor) after the save.
        if (positional.Length != (hooks?.PathFor is null ? 1 : 0) || flags.Length > 1 || flags.Any(f => f is not ("--tpm" or "--secure-enclave")))
            throw new UsageException(usage);
        var path = hooks?.PathFor is null ? positional[0] : null;
        HardwareBackend? hardware = flags switch
        {
            ["--tpm"] => HardwareBackend.Tpm,
            ["--secure-enclave"] => HardwareBackend.SecureEnclave,
            _ => null,
        };
        // Brief T74 D5: a 0.3.3 plain pending key is removed from the config folder first, whatever happens next.
        LegacyKeySweep.Run(ctx);
        // Brief T74 D1: this run's one clock reading, for the request file's and the pending config's times; a clock
        // outside what a file can carry refuses before any question, hardware call or write.
        var now = EnrolmentNow(ctx);
        // Brief T11 decision 7: as soon as the flags are valid, before any prompt or write.
        SecureEnclaveTouchChoice.WarnIfNoTouch(ctx.Console, requirePresence);
        if (hardware is not null)
            return ExecuteHardwareRequest(ctx, hardware.Value, path, requirePresence ?? true, passwordFlag, passwordFolder, hooks, now);
        var c = ctx.Console;

        var fileStore = ctx.Storage as IFileVaultStore;
        if (fileStore is not null && fileStore.Owner.FileExists(fileStore.ConfigFile))
        {
            if (!YesNo.Ask(c.Out.Write, c.ReadLine, "This machine already has a config. Overwrite and start a new slot request?", defaultAnswer: null))
                return Declined(hooks);
        }

        Banner.Write(c.Out, "tswap - Slot Request (new machine)");
        c.Out.WriteLine("Enrolling one YubiKey for this machine's slot, then generating the slot's");
        PrintRequestIntroTail(c, hooks);

        // Brief T17 ruling 16, brief T74 D4: a YubiKey password request reads the folder's vault-password file and asks
        // for the password now, so the pending key is sealed with the v2 KEK_slot the finished slot will have.
        byte[]? vaultPassword = null, vaultId = null;
        StretchedPassword? stretched = null;
        if (VaultPasswordChoice.Decide(ctx, passwordFlag, HardwareBackend.YubiKey))
        {
            (vaultPassword, var file, var vaultDir, vaultId) = ReadRequestVaultPassword(ctx, passwordFolder);
            stretched = VaultPasswordChoice.AskUnverified(ctx, file, vaultDir);
        }
        using var stretchedScope = stretched;

        c.Out.WriteLine("Insert the YubiKey to enrol and press Enter...");
        if (!c.IsInputRedirected) c.ReadLine();

        var slotKeyPair = SlotKeyPair.Generate();
        var slotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
        var times = EnrolmentTimes.ForNow(now);
        YubiKeySlotBlob blob;
        string hwBlob;
        byte[]? kekSlot = null;
        // Brief T74 D4: KEK_slot and the pending private key are released on every path from here to the config save.
        try
        {
            (blob, kekSlot) = YubiKeySlotEnrolment.Enrol(ctx, slotId, password: stretched);

            var rngMode = YubiKeySlotEnrolment.AskRngMode(c, read: true);

            hwBlob = Convert.ToBase64String(blob.Encode());
            SavePendingRequest(ctx, hooks, now, requiresTouch: blob.RequiresTouch, rngMode, backend: null,
                slotId, slotKeyPair, kekSlot, hwBlob, vaultPassword, times);
            // No SaveSecrets call: there is no vault yet — 'slot accept' is what first creates one,
            // once it has a real K_v to encrypt an empty database under.
        }
        finally
        {
            ReleaseSecret(ctx, "kek-slot", kekSlot);
            ReleaseSecret(ctx, "pending-private-key", slotKeyPair.PrivateKey);
        }
        // Brief T74 D8: a new pending request makes every kept approve file useless here.
        DeleteApproveFiles(ctx, approvePath: null);

        path = SavedRequest(hooks, path, slotId);
        WriteRequestFile(ctx, path, slotId, slotKeyPair.PublicKey, hwBlob, times, vaultId);
        if (hooks is not null)
            hooks.Written = true;

        Banner.Write(c.Out, "✓ SLOT REQUEST CREATED");
        c.Out.WriteLine($"YubiKey Serial: {blob.Serial}");
        YubiKeySlotEnrolment.PrintTouchPolicy(c, blob);
        if (vaultPassword is not null)
            c.Out.WriteLine("This slot needs the vault password: 'slot accept' asks for it again.");
        PrintFingerprint(c, "This machine's slot", slotKeyPair.PublicKey, hooks?.FingerprintNote);
        c.Out.WriteLine($"\nRequest file written to: {Validation.TerminalSafeLine(path)}");
        c.Out.WriteLine(RequestValidUntilLine(times));
        // Brief T34 (#337.1): 'slot enrol' carries the files itself.
        if (hooks is not null)
            return 0;
        c.Out.WriteLine("Move this file to an already-enrolled machine yourself (scp/USB/paste) —");
        c.Out.WriteLine("do not drop it in a sync folder. There, run:");
        c.Out.WriteLine($"  sudo {ctx.Prefix} slot approve <this-file> <approve-file>");
        c.Out.WriteLine("then bring the resulting approve file back here and, with this YubiKey plugged in, run:");
        c.Out.WriteLine($"  {ctx.Prefix} slot accept <approve-file>");
        return 0;
    }

    /// <summary>
    /// Brief T5 decision 2 (issue #152): <c>slot request --tpm</c>/<c>--secure-enclave</c>. The
    /// machine enrols its own TPM or Secure Enclave through <see cref="IHardwareEnrolmentService"/>
    /// (as <c>init --tpm</c> does), keeps the sealed/wrapped <c>KEK_slot</c> blob in
    /// <see cref="Config.PendingSlotHwBlob"/> with <see cref="Config.Backend"/> set, and sends the
    /// blob in the request file. <c>KEK_slot</c> first seals the pending private key (brief T74), then is zeroed:
    /// <c>slot accept</c> recovers it from the blob. No YubiKey is touched.
    /// </summary>
    private static int ExecuteHardwareRequest(CommandContext ctx, HardwareBackend backend, string? path, bool requirePresence,
        bool? passwordFlag, string? passwordFolder, RequestHooks? hooks, DateTimeOffset now)
    {
        var c = ctx.Console;
        // Throws a clear TswapException on an OS without this hardware, before any output.
        var enrolment = HardwareServices.Enrolment(backend, ctx.TestKey, ctx.OwnerScope, requirePresence, ctx.Console.Error);
        var hardware = backend == HardwareBackend.Tpm ? "TPM" : "Secure Enclave";

        var fileStore = ctx.Storage as IFileVaultStore;
        if (fileStore is not null && fileStore.Owner.FileExists(fileStore.ConfigFile))
        {
            if (!YesNo.Ask(c.Out.Write, c.ReadLine, "This machine already has a config. Overwrite and start a new slot request?", defaultAnswer: null))
                return Declined(hooks);
        }

        Banner.Write(c.Out, "tswap - Slot Request (new machine)");
        c.Out.WriteLine($"Enrolling this machine's {hardware} for its slot, then generating the slot's");
        PrintRequestIntroTail(c, hooks);

        // Brief T17 ruling 16: a TPM or Secure Enclave request asks for the password now and seals with it
        // (unchecked: there is no K_v here; 'slot accept' checks it against the verifier).
        byte[]? vaultPassword = null, vaultId = null;
        byte[]? kekSlot = null;
        byte[] sealedBlob;
        var slotKeyPair = SlotKeyPair.Generate();
        var slotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
        var times = EnrolmentTimes.ForNow(now);
        string hwBlob;
        // Brief T74 D4: the pending key is sealed under the KEK_slot the enrolment returns (the finished slot's own);
        // both are released on every path from the keypair to the config save (a password read or prompt that throws,
        // an enrolment that throws, a save that fails).
        try
        {
            if (VaultPasswordChoice.Decide(ctx, passwordFlag, backend))
            {
                (vaultPassword, var file, var vaultDir, vaultId) = ReadRequestVaultPassword(ctx, passwordFolder);
                using var stretched = VaultPasswordChoice.AskUnverified(ctx, file, vaultDir);
                (kekSlot, sealedBlob) = enrolment.Enrol(stretched);
            }
            else
            {
                (kekSlot, sealedBlob) = enrolment.Enrol(password: null);
            }

            hwBlob = Convert.ToBase64String(sealedBlob);
            // As init --tpm/--secure-enclave (brief T11 decision 6): the Secure Enclave key requires
            // presence unless --no-touch; a TPM key here has no PIN/PCR policy (#133). 'slot accept'
            // carries this through to the final config.
            SavePendingRequest(ctx, hooks, now, requiresTouch: backend == HardwareBackend.SecureEnclave && requirePresence,
                RngMode.System, backend, slotId, slotKeyPair, kekSlot, hwBlob, vaultPassword, times);
        }
        finally
        {
            ReleaseSecret(ctx, "kek-slot", kekSlot);
            ReleaseSecret(ctx, "pending-private-key", slotKeyPair.PrivateKey);
        }
        // Brief T74 D8: a new pending request makes every kept approve file useless here.
        DeleteApproveFiles(ctx, approvePath: null);

        path = SavedRequest(hooks, path, slotId);
        WriteRequestFile(ctx, path, slotId, slotKeyPair.PublicKey, hwBlob, times, vaultId, backend);
        if (hooks is not null)
            hooks.Written = true;

        Banner.Write(c.Out, "✓ SLOT REQUEST CREATED");
        c.Out.WriteLine($"Backend: {hardware}");
        if (vaultPassword is not null)
            c.Out.WriteLine("This slot needs the vault password: 'slot accept' asks for it again and checks it.");
        if (backend == HardwareBackend.SecureEnclave)
        {
            c.Out.WriteLine(SecureEnclaveTouchChoice.Summary(requirePresence));
            // Known gap (docs/design/hardware-backends.md): the request file doesn't carry the posture.
            if (!requirePresence)
                c.Out.WriteLine("The approving machine can't see that this slot needs no presence: tell whoever approves it.");
        }
        PrintFingerprint(c, "This machine's slot", slotKeyPair.PublicKey, hooks?.FingerprintNote);
        c.Out.WriteLine($"\nRequest file written to: {Validation.TerminalSafeLine(path)}");
        c.Out.WriteLine(RequestValidUntilLine(times));
        // Brief T34 (#337.1): 'slot enrol' carries the files itself.
        if (hooks is not null)
            return 0;
        c.Out.WriteLine("Move this file to an already-enrolled machine yourself (scp/USB/paste) —");
        c.Out.WriteLine("do not drop it in a sync folder. There, run:");
        c.Out.WriteLine($"  sudo {ctx.Prefix} slot approve <this-file> <approve-file>");
        c.Out.WriteLine("then bring the resulting approve file back here and run:");
        c.Out.WriteLine($"  {ctx.Prefix} slot accept <approve-file>");
        return 0;
    }

    /// <summary>
    /// Builds the pending-request config of either request path, backs up a config file this machine already has
    /// (reporting the backup to <paramref name="hooks"/>) and saves it. <paramref name="backend"/> is null for a
    /// YubiKey request, which leaves the field out of the file. The caller still owns <paramref name="kekSlot"/> and
    /// the private key and releases both, also when this throws.
    /// </summary>
    private static void SavePendingRequest(CommandContext ctx, RequestHooks? hooks, DateTimeOffset now, bool? requiresTouch,
        RngMode rngMode, HardwareBackend? backend, byte[] slotId, SlotKeyPair slotKeyPair, byte[] kekSlot, string hwBlob,
        byte[]? vaultPassword, EnrolmentTimes times)
    {
        var config = new Config(
            YubiKeySerials: [],
            RedundancyXor: "",
            Created: now.UtcDateTime,
            RequiresTouch: requiresTouch,
            RngMode: rngMode,
            Backend: backend,
            PendingSlotId: Convert.ToBase64String(slotId),
            PendingSlotPublicKey: Convert.ToBase64String(slotKeyPair.PublicKey),
            PendingSlotHwBlob: hwBlob,
            PendingVaultPassword: vaultPassword is null ? null : Convert.ToBase64String(vaultPassword),
            PendingSlotSealedKey: Convert.ToBase64String(
                PendingSlotKeySeal.Seal(slotKeyPair.PrivateKey, kekSlot, slotId, slotKeyPair.PublicKey, times)),
            PendingRequestCreatedAt: times.CreatedAt,
            PendingRequestValidForSeconds: times.ValidForSeconds);
        config = KeepRecordStoreFields(ctx, config);
        config = SecurityWarnings.Acknowledge(config); // brief T7 item 5: a YubiKey's posture is explained below

        if (ctx.Storage is IFileVaultStore fileStore && fileStore.Owner.FileExists(fileStore.ConfigFile))
        {
            var backup = fileStore.BackupConfig();
            if (hooks is not null)
                hooks.BackupPath = backup;
        }
        ctx.Storage.SaveConfig(config);
    }

    /// <summary>
    /// Brief T27: what <c>slot enrol</c> learns from its request step. <see cref="PathFor"/> makes the request file's path
    /// from the new slot id, after the pending config is saved; the other fields report what happened.
    /// </summary>
    private sealed class RequestHooks
    {
        public Func<byte[], string>? PathFor { get; init; }
        public bool Declined { get; set; }
        public string? BackupPath { get; set; }
        public bool Saved { get; set; }
        public bool Written { get; set; }
        public string? RequestPath { get; set; }

        /// <summary>Brief T34 (#337.2): the lines under this machine's slot fingerprint, instead of the v0 note.</summary>
        public string[]? FingerprintNote { get; init; }
    }

    /// <summary>
    /// The request intro's last two lines and its blank line: by hand, how the request file travels; from
    /// <c>slot enrol</c> (brief T34, #337.1), that enrol has the host approve it.
    /// </summary>
    private static void PrintRequestIntroTail(IConsole c, RequestHooks? hooks)
    {
        if (hooks is null)
        {
            c.Out.WriteLine("X25519 keypair. Nothing is shared or usable as a vault yet — carry the request");
            c.Out.WriteLine("file this produces to an already-enrolled machine and run 'slot approve' there.\n");
            return;
        }
        c.Out.WriteLine("X25519 keypair. Nothing is shared or usable as a vault yet: 'slot enrol' has");
        c.Out.WriteLine("the host approve the request next.\n");
    }

    private static int Declined(RequestHooks? hooks)
    {
        if (hooks is not null)
            hooks.Declined = true;
        return 0;
    }

    /// <summary>The request file's path once the pending config is saved (brief T27: from the slot id, for enrol).</summary>
    private static string SavedRequest(RequestHooks? hooks, string? path, byte[] slotId)
    {
        if (hooks is null)
            return path!;
        hooks.Saved = true;
        hooks.RequestPath = path ?? hooks.PathFor!(slotId);
        return hooks.RequestPath;
    }

    /// <summary>Ruling 16: <c>slot request --password</c> without a vault folder that has a <c>vault-password</c> file.</summary>
    internal const string RequestNeedsFolderText =
        "slot request --password needs the shared vault folder (its vault-password file). Enrol without the password and re-enrol this slot later, or pass --vault-dir.";

    /// <summary>Brief T24 (b): <c>--vault-dir</c> names no folder.</summary>
    internal static string RequestFolderMissingText(string given, string full) =>
        $"slot request --vault-dir {given}: there is no folder {full}. Nothing was changed. Check the path; the shared vault " +
        "folder holds the vault's 'keyring' file.";

    /// <summary>Brief T24 (c): the folder holds no keyring (accept's A6 wording).</summary>
    internal static string RequestNotAVaultFolderText(string folder) =>
        $"{folder} has no keyring, so it is not a shared vault folder. Nothing was changed. Point --vault-dir at the folder " +
        "the enrolled machines share (its 'keyring' file must be there).";

    /// <summary>
    /// Brief T24 (d): password slots, but no <c>vault-password</c> file. Not "no password yet": a first password here would
    /// be a second, conflicting one.
    /// </summary>
    internal static string RequestPasswordFileMissingText(string folder) =>
        $"The vault in {folder} has slots that need the vault password, but the folder has no vault-password file. If it is " +
        "synced, wait for the sync; otherwise restore it from a backup of the folder. Nothing was changed.";

    /// <summary>Brief T24 (e, issue #309 comments 2 and 3): the vault has no password yet, so there is none to join.</summary>
    internal static string RequestNoPasswordYetText(string folder, string prefix) =>
        $"The vault in {folder} has no vault password yet (no slot needs one, and the folder has no vault-password file), so " +
        $"there is none to join. The first one is created on a machine that already opens the vault, with sudo {prefix} slot " +
        "add --tpm --password (or --secure-enclave, --yubikey or --fido2, with --password). If this machine already opens it, " +
        "run that here instead of slot request. Otherwise enrol without --password.";

    /// <summary>
    /// Brief T17 ruling 16: the <c>vault-password</c> file a password request records, read from
    /// <paramref name="folder"/> (<c>--vault-dir</c>) or else from the vault folder of this machine's existing
    /// config, and decoded strictly for that folder's keyring. Brief T24 tells the failures apart, in this order:
    /// no folder known (<see cref="RequestNeedsFolderText"/>), no such folder, no keyring there, password slots but no
    /// <c>vault-password</c> file, no vault password yet. Conflict copies keep ruling 2's message (they are refused
    /// while the file is read, before the last two).
    /// </summary>
    private static (byte[] Bytes, VaultPasswordFile File, string VaultDir, byte[] VaultId) ReadRequestVaultPassword(CommandContext ctx, string? folder)
    {
        var fileStore = ctx.Storage as IFileVaultStore;
        var vaultDir = folder is not null ? Path.GetFullPath(folder) : (ctx.Storage as RecordVaultStore)?.VaultDir;
        if (vaultDir is null)
            throw new TswapException(RequestNeedsFolderText);
        if (folder is not null && !Directory.Exists(vaultDir))
            throw new TswapException(RequestFolderMissingText(folder, vaultDir));
        var owner = fileStore?.Owner ?? DirectoryOwnerMatcher.Default;
        var folderStore = FolderStore(ctx, vaultDir, owner);
        if (!owner.FileExists(folderStore.KeyringFile))
            throw new TswapException(RequestNotAVaultFolderText(vaultDir));
        var bytes = folderStore.ReadVaultPasswordBytes();
        var keyring = folderStore.ReadKeyring();
        if (bytes is null)
            throw new TswapException(keyring.Slots.Any(s => s.Kind == SlotKind.Machine && SlotPassword.Requires(s))
                ? RequestPasswordFileMissingText(vaultDir)
                : RequestNoPasswordYetText(vaultDir, ctx.Prefix));
        return (bytes, VaultPasswordFile.Decode(bytes, keyring.VaultId), vaultDir, keyring.VaultId);
    }

    /// <summary>A record store for the shared vault folder <paramref name="vaultDir"/>, for reading and writing its files.</summary>
    private static RecordVaultStore FolderStore(CommandContext ctx, string vaultDir, DirectoryOwnerMatcher owner) =>
        RecordVaultStore.ForFolder(vaultDir,
            new Config([], "", ctx.Time.GetUtcNow().UtcDateTime, Store: RecordVaultStore.StoreName, VaultDir: vaultDir, OriginId: RecordVaultStore.NewOriginId()),
            owner, ctx.Time);

    /// <summary>#504: <c>slot approve</c>'s refusal of a request that names another vault than this machine's.</summary>
    internal const string RequestForAnotherVaultText =
        "This slot request is for another vault than this machine's: it was made with another vault's folder and password. " +
        "Nothing was changed. Approve it on a machine that uses that vault, or have the slot requested again with this " +
        "vault's folder.";

    /// <summary>#504: <c>slot accept</c>'s refusal of an approve file of another vault than the folder this machine uses.</summary>
    internal const string ApproveOfAnotherVaultText =
        "This approve file is for another vault than the vault folder this machine uses (its vault id, keyring version or k differs). Nothing was changed. To join " +
        "that vault, name its folder with --vault-dir; to add this machine to the vault it uses, have its request approved on " +
        "a machine that uses the same one.";

    private static void WriteRequestFile(CommandContext ctx, string path, byte[] slotId, byte[] publicKey, string hwBlob,
        EnrolmentTimes times, byte[]? vaultId, HardwareBackend? backend = null)
    {
        var file = new SlotRequestFile(
            SlotRequestFile.CurrentFormatVersion,
            Convert.ToBase64String(slotId),
            Convert.ToBase64String(publicKey),
            hwBlob,
            backend,
            times.CreatedAt,
            times.ValidForSeconds,
            vaultId is null ? null : Convert.ToBase64String(vaultId));
        ctx.WriteOutputFile(path, SlotEnrolmentFileCodec.SerializeRequest(file));
    }

    /// <summary>
    /// Brief T34 (#337.3): the staged approve's note under the requester's fingerprint: approve doesn't wait, and the check
    /// that counts is the approve file's fingerprint, which the joining machine asks the person to confirm.
    /// </summary>
    internal static readonly string[] StagedApproveFingerprintNote =
    [
        "(The joining machine shows the same fingerprint. Nothing here waits for you:",
        " the check to make is the approve file fingerprint below, which the joining",
        " machine asks you to confirm.)",
    ];

    // --- slot approve (runs on an already-enrolled machine) ---

    /// <summary>
    /// Unlocks this machine's own keyring vault to recover <c>K_v</c>, then wraps it to the
    /// requesting machine's public key using the exact same construction as the recovery slot
    /// (issue #120, <see cref="RecoverySlotWrap"/>) — an ephemeral X25519 keypair, ECDH against
    /// the recipient's public key, HKDF into a KEK, <see cref="SlotPayloadWrap.Wrap"/>. That type
    /// already wraps an arbitrary 32-byte payload to an arbitrary X25519 public key with no
    /// assumption it's specifically a "recovery" key, so it is reused wholesale here rather than
    /// duplicated.
    ///
    /// <para>Design decision #3 (this issue's PR body): the approve file carries this machine's
    /// <em>entire</em> current slot list, not just the new slot's material, so the accepting
    /// machine's local keyring ends up a complete (if manually-propagated) picture of the fleet.
    /// </para>
    /// </summary>
    private static int ExecuteApprove(CommandContext ctx, string[] args)
    {
        var approveUsage = $"{ctx.Prefix} slot approve <request-file> <approve-file> [{RecoveryKeyFlag}]";
        // Brief T28: --staged <id> --expect <sha256> reads the request from the staging folder and writes approve.json there.
        var (stagedArgs, stagedId, expect) = SplitStaged(args, $"{ctx.Prefix} {StagedApproveForm}");
        var (positional, withRecoveryKey) = SplitRecoveryKeyFlag(stagedArgs);
        if (stagedId is not null && (positional.Length != 0 || withRecoveryKey))
            throw new UsageException($"{ctx.Prefix} {StagedApproveForm}" +
                "\n--staged takes no file and no --recovery-key-stdin: the request is the staged one, and the vault opens with this machine's hardware.");
        if (stagedId is null && (positional.Length != 2 || positional.Any(a => a.StartsWith("--"))))
            throw new UsageException(approveUsage);
        var requestPath = stagedId is null ? positional[0] : "";
        var approvePath = stagedId is null ? positional[1] : "";
        // Brief T27: a '-' request file is read from stdin, which then can't carry the recovery key too.
        if (requestPath == StdioPath && withRecoveryKey)
            throw new UsageException(approveUsage + StdinCarriesOneText("request file"));

        // Security-critical: this unlocks the *existing* vault and produces an artifact that
        // decrypts K_v for whoever holds the private key matching the (attacker-suppliable)
        // request file's public key — exactly export's threat model. Must run before anything
        // else: reading the request file (or stdin), unlocking, and writing output are all gated on this.
        ctx.RequireSudo("slot approve");
        // Brief T74 D5: a 0.3.3 plain pending key is removed from the config folder first, whatever happens next.
        LegacyKeySweep.Run(ctx);

        // Brief T27: with an approve file of '-', stdout carries the serialised approve file and nothing else: every
        // human line of this command (the unlock's included) goes to stderr, and the file is written to the original
        // stdout once, at the end.
        TextWriter? approveOut = null;
        if (approvePath == StdioPath)
        {
            approveOut = ctx.Console.Out;
            ctx = ctx with { Console = new HumanLinesToStderrConsole(ctx.Console) };
        }
        var c = ctx.Console;

        string requestText;
        string? stagedFolder = null;
        if (stagedId is not null)
        {
            (requestText, stagedFolder) = ReadStaged(ctx, stagedId, expect!, RequestFileName, "request file", "approved");
            requestPath = Path.Combine(stagedFolder, RequestFileName);
        }
        else if (requestPath == StdioPath)
            requestText = ReadStdinFile(ctx, "slot approve", "request file");
        else if (!File.Exists(requestPath))
            throw new TswapException($"Slot request file not found: {Validation.TerminalSafeLine(requestPath)}");
        else
            requestText = File.ReadAllText(requestPath);

        var request = SlotEnrolmentFileCodec.DeserializeRequest(requestText);
        var requesterPublicKey = SlotEnrolmentFileCodec.DecodeFixed(request.PublicKey, SlotKeyPair.KeySize, "slot request file's public key");
        var newSlotId = SlotEnrolmentFileCodec.DecodeFixed(request.SlotId, KeyringFormat.SlotIdSize, "slot request file's slot id");
        // Brief T4 decision 6: the request enrols one YubiKey and carries its blob (strictly
        // decoded by DeserializeRequest). Without one there is no slot to approve.
        // Brief T5 decision 2: or its TPM / Secure Enclave, whose blob is opaque here.
        var requestedBackend = request.Backend ?? HardwareBackend.YubiKey;
        string enrolled;
        if (requestedBackend == HardwareBackend.YubiKey)
        {
            if (request.HwBlob is null)
                throw new TswapException(
                    "This slot request carries no YubiKey slot blob, so it names no key to enrol. On the requesting " +
                    "machine, run 'tswap slot request <file>' again with one YubiKey plugged in.");
            var requestedKey = RequestedOtpBlob(
                SlotEnrolmentFileCodec.DecodeVariable(request.HwBlob, "slot request file's YubiKey slot blob"));
            enrolled = $"YubiKey {requestedKey.Serial}";
        }
        else
        {
            if (request.HwBlob is null)
                throw new TswapException(
                    $"This '{requestedBackend.DisplayName}' slot request carries no hardware blob, so no device could open " +
                    "its slot. On the requesting machine, run its 'tswap slot request' again.");
            enrolled = requestedBackend == HardwareBackend.Tpm ? "its TPM" : "its Secure Enclave";
        }

        c.Out.WriteLine($"Read slot request from: {(requestPath == StdioPath ? "stdin" : requestPath)}");
        c.Out.WriteLine($"The requesting machine enrols {enrolled} as its own slot.");
        // Brief T34 (#337.3): a staged approve runs for 'slot enrol', which asks the person to confirm the approve file's
        // fingerprint; approve itself doesn't wait.
        if (stagedId is not null)
        {
            PrintFingerprint(c, "Requesting machine's slot", requesterPublicKey, StagedApproveFingerprintNote);
            c.Out.WriteLine();
        }
        else
        {
            PrintFingerprint(c, "Requesting machine's slot", requesterPublicKey);
            c.Out.WriteLine("Compare this against the fingerprint shown on the requesting machine before continuing.\n");
        }

        // Brief T74 D1: the request's window on this machine's clock, before the config is loaded or the vault unlocked;
        // the approve file gets a window of its own from the same reading.
        var now = EnrolmentNow(ctx);
        switch (EnrolmentValidity.Check(request.Times, now))
        {
            case EnrolmentValidityState.Expired:
                throw new TswapException(RequestExpiredText(request.Times, ctx.Prefix));
            case EnrolmentValidityState.FromTheFuture:
                throw new TswapException(RequestFromTheFutureText(request.Times, now, ctx.Prefix));
        }
        var approveTimes = EnrolmentTimes.ForNow(now);

        var config = ctx.Storage.LoadConfig();
        if (config.Keyring is null)
            throw new TswapException(
                "This machine has no keyring vault to approve from. Run 'tswap init' here first " +
                "(a classic, non-keyring vault has no K_v to share — see docs/multi-machine.md).");

        var keyring = DecodeKeyringOrCorrupt(config);
        RequireKeyringThatTakesYubiKeySlots(keyring);
        // #504: before the unlock, so no key of this vault is wrapped for a machine that asked for another one.
        if (request.VaultId is not null
            && !SlotEnrolmentFileCodec.DecodeFixed(request.VaultId, KeyringFormat.VaultIdSize, "slot request file's vault id")
                .AsSpan().SequenceEqual(keyring.VaultId))
            throw new TswapException(RequestForAnotherVaultText);

        // Brief T17 ruling 16: the approve file carries this vault's vault-password file. A request for a
        // password slot needs it; any other request gets it too when the folder has one, because the new
        // copy's other slots may need it.
        var requestHwBlob = SlotEnrolmentFileCodec.DecodeVariable(request.HwBlob, "slot request file's hardware blob");
        var requestNeedsPassword = SlotPassword.Classify(new Slot(newSlotId, requesterPublicKey, [], SlotKind.Machine, requestHwBlob))
            == SlotPasswordKind.Password;
        var vaultPassword = ApproveVaultPassword(ctx, keyring, requestNeedsPassword);

        var vaultKey = UnlockForKeyringChange(ctx, config, keyring, withRecoveryKey);
        byte[] ephemeralPublicKey, wrapped;
        try
        {
            (ephemeralPublicKey, wrapped) = RecoverySlotWrap.Wrap(
                vaultKey, requesterPublicKey, keyring.FormatVersion, keyring.VaultId, keyring.K, newSlotId,
                aadSuffix: EnrolmentValidity.AadSuffix(approveTimes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
        }

        var approveFile = new SlotApproveFile(
            SlotApproveFile.CurrentFormatVersion,
            keyring.FormatVersion,
            Convert.ToBase64String(keyring.VaultId),
            keyring.K,
            keyring.Slots.Select(s => new SlotDto(
                Convert.ToBase64String(s.SlotId),
                Convert.ToBase64String(s.PublicKey),
                Convert.ToBase64String(s.Wrapped),
                s.Kind,
                s.HwBlob is { Length: > 0 } hwBlob ? Convert.ToBase64String(hwBlob) : null)).ToList(),
            request.SlotId,
            request.PublicKey,
            Convert.ToBase64String(ephemeralPublicKey),
            Convert.ToBase64String(wrapped),
            request.HwBlob,
            request.Backend,
            vaultPassword is null ? null : Convert.ToBase64String(vaultPassword),
            approveTimes.CreatedAt,
            approveTimes.ValidForSeconds);

        var approveText = SlotEnrolmentFileCodec.SerializeApprove(approveFile);
        // Brief T28 (A3): staged, the approve file is serialised once into a buffer, that buffer is written, and the
        // fingerprint printed below is computed over it (never a re-read of the file).
        byte[]? stagedApprove = null;
        if (stagedFolder is not null)
        {
            stagedApprove = System.Text.Encoding.UTF8.GetBytes(approveText);
            var stagedApprovePath = Path.Combine(stagedFolder, ApproveFileName);
            ctx.WriteOutputFile(stagedApprovePath, stagedApprove);
            ctx.StagedSeams?.AfterApproveWritten?.Invoke(stagedApprovePath);
        }
        else if (approveOut is null)
            ctx.WriteOutputFile(approvePath, approveText);

        // Brief T5 decision 1: remember what was approved, so 'slot merge' can add the finished
        // slot without asking. Only after the approve file is written: a failed approve records
        // nothing. One entry per slot id (approving the same request again refreshes it).
        var approved = (config.ApprovedSlots ?? [])
            .Where(a => a.SlotId != request.SlotId)
            .Append(new ApprovedSlot(request.SlotId, request.PublicKey, ctx.Time.GetUtcNow().UtcDateTime,
                Convert.ToHexString(SHA256.HashData(SlotEnrolmentFileCodec.DecodeVariable(request.HwBlob, "slot request file's hardware blob")))))
            .ToList();
        ctx.Storage.SaveConfig(config with { ApprovedSlots = approved });

        if (stagedApprove is not null)
        {
            c.Out.WriteLine("✓ Approved. The joining machine collects the approve file next.");
            c.Out.WriteLine($"Approve file fingerprint: {ApproveFileFingerprint(stagedApprove)}");
            CryptographicOperations.ZeroMemory(stagedApprove);
            return 0;
        }
        if (approveOut is not null)
        {
            // Brief T27: once, after the ApprovedSlots save, to the original stdout.
            approveOut.Write(approveText);
            approveOut.Flush();
            c.Out.WriteLine("✓ Approved. Approve file written to stdout.");
        }
        else
            c.Out.WriteLine($"✓ Approved. Approve file written to: {Validation.TerminalSafeLine(approvePath)}");
        c.Out.WriteLine(ApproveValidUntilLine(approveTimes));
        c.Out.WriteLine("This machine's own keyring is unchanged until the requesting machine's receipt is merged:");
        c.Out.WriteLine("'slot accept' there writes a receipt; bring it back here and run");
        c.Out.WriteLine($"  sudo {ctx.Prefix} slot merge <receipt-file>");
        c.Out.WriteLine("Carry this file back to the requesting machine yourself (scp/USB/paste) —");
        c.Out.WriteLine("do not drop it in a sync folder — then run 'slot accept' there.");
        return 0;
    }

    /// <summary>
    /// Brief T17 ruling 16: this vault folder's <c>vault-password</c> bytes for the approve file, decoded strictly
    /// for this vault first. A password request (<paramref name="required"/>) refuses without them; for any
    /// other request a missing file is simply left out, and an unusable one (conflict copies) is left out with a
    /// note, since the new slot doesn't need it.
    /// </summary>
    private static byte[]? ApproveVaultPassword(CommandContext ctx, TswapCore.Keyring.Keyring keyring, bool required)
    {
        var store = ctx.Storage as RecordVaultStore;
        if (required)
        {
            var bytes = store?.ReadVaultPasswordBytes() ?? throw new TswapException(
                "This slot request is for a slot with the vault password, but this machine's vault folder has no vault-password " +
                "file to send with it. Approve it on a machine whose vault folder has the file, or have the slot requested without --password.");
            VaultPasswordFile.Decode(bytes, keyring.VaultId);
            return bytes;
        }
        if (store is null)
            return null;
        try
        {
            var bytes = store.ReadVaultPasswordBytes();
            if (bytes is not null)
                VaultPasswordFile.Decode(bytes, keyring.VaultId);
            return bytes;
        }
        catch (TswapException ex)
        {
            ctx.Console.Error.WriteLine($"Note: the approve file carries no vault-password file ({ex.Message})");
            return null;
        }
    }

    // --- slot accept (runs back on the new machine) ---

    /// <summary>
    /// Recovers <c>K_v</c> from the approve file (via <see cref="RecoverySlotWrap.Unwrap"/>,
    /// mirroring <see cref="ExecuteApprove"/>'s wrap), then builds this machine's own real
    /// <see cref="SlotKind.Machine"/> slot exactly the way <c>InitCommand.BuildKeyringConfig</c>
    /// does for a fresh vault (via <see cref="MachineSlotWrap"/>) — this is functionally "the
    /// enrolment half of a keyring <c>init</c>," not a new primitive. The finalised
    /// <see cref="Keyring"/> is the approve file's <see cref="SlotApproveFile.ExistingSlots"/>
    /// plus this new slot (design decision #3), and the pending fields (the slot id, public key, sealed private key,
    /// blob, vault-password copy and window) are cleared now that they're baked into the real keyring. Brief T74: the
    /// steps run in D6's order (the sweep, the window, the password, KEK_slot, the unseal, the unwrap, the verifier, the
    /// save), then the approve file read and the kept ones are deleted, before the receipt is written.
    /// </summary>
    /// <param name="approveText">Brief T28: the approve file's text as <c>slot enrol</c> received it (its fingerprint was
    /// computed over those bytes), parsed instead of a re-read of the file at the path; null: the file.</param>
    /// <param name="fromEnrol">Brief T34 (#337.1): run by <c>slot enrol</c>, which has the host merge the receipt itself, so
    /// the closing lines say that instead of how to carry it.</param>
    private static int ExecuteAccept(CommandContext ctx, string[] args, string? approveText = null, bool fromEnrol = false)
    {
        var acceptUsage = $"{ctx.Prefix} slot accept <approve-file> [--receipt <file>] [--vault-dir <shared folder>]";
        // Brief T6 decision 8: --vault-dir joins a shared vault folder (record store).
        string? vaultDir = null;
        var vaultDirIndex = Array.IndexOf(args, "--vault-dir");
        if (vaultDirIndex >= 0)
        {
            if (vaultDirIndex + 1 >= args.Length || args[vaultDirIndex + 1].StartsWith("--"))
                throw new UsageException(acceptUsage);
            vaultDir = Path.GetFullPath(args[vaultDirIndex + 1]);
            args = [.. args[..vaultDirIndex], .. args[(vaultDirIndex + 2)..]];
        }
        string path;
        string? receiptPath = null;
        switch (args)
        {
            case [var p]:
                path = p;
                break;
            case [var p, "--receipt", var r]:
                path = p;
                receiptPath = r;
                break;
            case ["--receipt", var r, var p]:
                path = p;
                receiptPath = r;
                break;
            default:
                throw new UsageException(acceptUsage);
        }
        if (path.StartsWith("--") || receiptPath?.StartsWith("--") == true)
            throw new UsageException(acceptUsage);
        var receiptGiven = receiptPath is not null;
        receiptPath ??= path + ".receipt.json";
        // Brief T74 D6 step 1: the receipt is written after the approve file is deleted; it can't be the same file.
        if (NamesTheSameFile(path, receiptPath))
            throw new UsageException(acceptUsage + "\n--receipt can't be the approve file.");
        var c = ctx.Console;

        if (!File.Exists(path))
            throw new TswapException($"Slot approve file not found: {Validation.TerminalSafeLine(path)}");

        // Fix round 1 (A6): --vault-dir joins an existing shared folder only.
        if (vaultDir is not null && ctx.Storage is IFileVaultStore joinStore
            && !joinStore.Owner.FileExists(Path.Combine(vaultDir, RecordVaultStore.KeyringFileName)))
            throw new TswapException(
                $"{vaultDir} has no keyring, so it is not a shared vault folder. Nothing was changed. Point --vault-dir at the " +
                "folder the enrolled machines share (its 'keyring' file must be there).");

        // #507: before anything changes, and after --vault-dir is known to be a vault folder. The default name isn't
        // checked: it is the approve file's with ".receipt.json" added, never one of tswap's own files, and an approve file
        // saved in the config folder must still work.
        if (receiptGiven)
            RequireReceiptOutsideTheVault(ctx, receiptPath, vaultDir);

        // Brief T74 D6 step 2: a 0.3.3 plain pending key is removed first, whatever happens next.
        LegacyKeySweep.Run(ctx);

        var config = ctx.Storage.LoadConfig();
        if (config.PendingSlotId is null || config.PendingSlotPublicKey is null)
            throw new TswapException("No pending 'slot request' found on this machine. Run 'tswap slot request <file>' first.");
        // Brief T74 D6 step 3: a pending request made (or last saved) by 0.3.3 has no sealed key: its plain one is gone.
        if (config.PendingSlotSealedKey is null)
            throw new TswapException(LegacyPendingText(ctx.Prefix));

        // Brief T4 decision 6: a pending request now enrols one YubiKey and keeps its blob. A
        // pending pair request from an older tswap has none and cannot be finished any more.
        if (config.PendingSlotHwBlob is null)
            throw new TswapException((config.Backend ?? HardwareBackend.YubiKey) == HardwareBackend.YubiKey
                ? "This machine's pending 'slot request' was made by an older tswap (a YubiKey pair enrolment), which " +
                  "is no longer supported. Run 'tswap slot request <file>' again with one YubiKey plugged in, and have " +
                  "it approved again."
                : $"Config is corrupted: this machine's pending '{config.Backend!.Value.DisplayName}' slot request has no hardware " +
                  "blob. Run 'tswap slot request' again on this machine, and have it approved again.");

        // Brief T74 D6 steps 5 and 6: the sealed key, the public key and the request's own window (this machine's copy,
        // not any file's), then the window on this machine's clock.
        var now = ctx.Time.GetUtcNow();
        var (sealedKey, pendingPublicKey, pendingTimes) = PendingSeal(config);
        RequirePendingValid(pendingTimes, now, ctx.Prefix);

        var approve = SlotEnrolmentFileCodec.DeserializeApprove(approveText ?? File.ReadAllText(path));

        var pendingSlotId = DecodePending(config.PendingSlotId, "slot id");

        var approveSlotId = SlotEnrolmentFileCodec.DecodeFixed(approve.NewSlotId, KeyringFormat.SlotIdSize, "approve file's slot id");
        if (!approveSlotId.AsSpan().SequenceEqual(pendingSlotId))
            throw new TswapException(
                "This approve file targets a different slot id than this machine's pending request. " +
                "Make sure you're pairing the right approve file with this machine's own 'slot request' output.");

        var approvePublicKey = SlotEnrolmentFileCodec.DecodeFixed(approve.NewSlotPublicKey, SlotKeyPair.KeySize, "approve file's public key");
        if (!approvePublicKey.AsSpan().SequenceEqual(pendingPublicKey))
            throw new TswapException(
                "This approve file's echoed public key does not match this machine's pending request. " +
                "Make sure you're pairing the right approve file with this machine's own 'slot request' output.");

        // Brief T5 decision 2: the pending request enrolled a YubiKey (Backend null) or this
        // machine's TPM / Secure Enclave; the approve file must name the same and carry the same blob.
        var backend = config.Backend ?? HardwareBackend.YubiKey;
        if (approve.NewSlotHwBlob is null)
            throw new TswapException(backend == HardwareBackend.YubiKey
                ? "This approve file carries no YubiKey slot blob for the new slot (made by an older tswap?). " +
                  "Have it approved again with this tswap version."
                : "This approve file carries no hardware blob for the new slot. Have it approved again with this tswap version.");
        if ((approve.NewSlotBackend ?? HardwareBackend.YubiKey) != backend)
            throw new TswapException(
                $"This approve file is for a '{(approve.NewSlotBackend ?? HardwareBackend.YubiKey).DisplayName}' slot, which does not " +
                $"match this machine's pending request ('{backend.DisplayName}'). " +
                "Make sure you're pairing the right approve file with this machine's own 'slot request' output.");
        var pendingHwBlob = DecodePending(config.PendingSlotHwBlob, "hardware blob");
        var approveHwBlob = SlotEnrolmentFileCodec.DecodeVariable(approve.NewSlotHwBlob, "approve file's new slot hardware blob");
        if (!approveHwBlob.AsSpan().SequenceEqual(pendingHwBlob))
            throw new TswapException(
                (backend == HardwareBackend.YubiKey ? "This approve file's YubiKey slot blob" : "This approve file's hardware blob") +
                " does not match this machine's pending request. " +
                "Make sure you're pairing the right approve file with this machine's own 'slot request' output.");
        var blob = backend == HardwareBackend.YubiKey ? RequestedOtpBlob(pendingHwBlob) : null;

        // Brief T74 D6 step 8: the approve file's window (the approver's times, bound into the K_v wrap below).
        switch (EnrolmentValidity.Check(approve.Times, now))
        {
            case EnrolmentValidityState.Expired:
                throw new TswapException(ApproveExpiredText(approve.Times, ctx.Prefix));
            case EnrolmentValidityState.FromTheFuture:
                throw new TswapException(ApproveFromTheFutureText(approve.Times, now));
        }

        var vaultId = SlotEnrolmentFileCodec.DecodeFixed(approve.VaultId, KeyringFormat.VaultIdSize, "approve file's vault id");
        var ephemeralPublicKey = SlotEnrolmentFileCodec.DecodeFixed(approve.NewSlotEphemeralPublicKey, SlotKeyPair.KeySize, "approve file's ephemeral public key");
        var wrapped = SlotEnrolmentFileCodec.DecodeVariable(approve.NewSlotWrapped, "approve file's wrapped slot payload");

        // Brief T17 ruling 16: the vault-password files of the request, the approve file and the target folder.
        var owner = (ctx.Storage as IFileVaultStore)?.Owner ?? DirectoryOwnerMatcher.Default;
        var targetStore = vaultDir is not null ? FolderStore(ctx, vaultDir, owner) : ctx.Storage as RecordVaultStore;
        // Another vault's folder is refused as that, before its vault-password file is read for this vault (which would
        // call that file unusable) and before any password or hardware is asked for.
        if (vaultDir is not null)
            KeyringUnion.RequireSameVault(
                targetStore!.ReadKeyring(), new TswapCore.Keyring.Keyring(approve.KeyringFormatVersion, vaultId, approve.K, []),
                "The shared folder's keyring");
        // #504: the folder this machine already uses, too; the save would refuse it only after the hardware was used and
        // the approve file's vault-password file written there.
        // As RequireSameVault does, the format version and k count too.
        else if (targetStore is not null && owner.FileExists(targetStore.KeyringFile) && targetStore.ReadKeyring() is var own
                 && (!own.VaultId.AsSpan().SequenceEqual(vaultId) || own.FormatVersion != approve.KeyringFormatVersion || own.K != approve.K))
            throw new TswapException(ApproveOfAnotherVaultText);
        var hasVaultPasswordData = false;
        var (approveVaultPassword, passwordFile) = CheckAcceptVaultPasswords(
            config, approve, targetStore, vaultId, new Slot(pendingSlotId, pendingPublicKey, [], SlotKind.Machine, pendingHwBlob));

        // Brief T74 D6 step 10: a password slot asks for the password. It can't be checked against the verifier yet
        // (that needs K_v, which needs the pending key, which needs KEK_slot), and a TPM counts a wrong one against its
        // lockout: for a TPM it is typed twice (#506), so a typo doesn't get that far.
        if (passwordFile is not null)
            VaultPasswordChoice.PrintTpmLockoutNotice(ctx, backend);
        using var stretched = passwordFile is null
            ? null
            : VaultPasswordChoice.AskUnverified(ctx, passwordFile, vaultDir ?? (ctx.Storage as RecordVaultStore)?.VaultDir,
                twice: backend == HardwareBackend.Tpm);

        // Steps 11-15: KEK_slot, the unsealed private key and K_v are released on every path out of here.
        byte[]? kekSlot = null, pendingPrivateKey = null, vaultKey = null;
        Slot machineSlot;
        TswapCore.Keyring.Keyring finalKeyring;
        try
        {
            // Step 11: KEK_slot, as the finished slot will recover it.
            VaultPasswordProvider? provider = stretched is null ? null : stretched.Clone;
            if (blob is not null)
            {
                // Re-derive this machine's KEK_slot from the key 'slot request' enrolled, with the blob it
                // saved (brief T4): the same key, challenge, salt and slot id give the same KEK_slot.
                if (!ctx.YubiKeys.ListSerials().Contains(blob.Serial))
                    throw new TswapException(
                        $"Plug in YubiKey {blob.Serial} (the key this machine's slot request enrolled) and run 'slot accept' again.");
                kekSlot = YubiKeySlotKek.Recover(ctx.YubiKeys, blob, pendingSlotId, provider);
            }
            else
            {
                // Brief T5 decision 2: unseal/unwrap the pending blob with this machine's TPM or Secure
                // Enclave (HardwareBlobLocator reads PendingSlotHwBlob for a pending config).
                // Fix round 1 (A5): on a record-store machine LoadConfig composes the shared keyring into
                // Config.Keyring; the pending blob is what this machine's hardware must open here.
                try
                {
                    kekSlot = ctx.Unlocker.UnlockHardware(config with { Keyring = null }, YubiKeySelection.FromChooser(serials => serials[0]), provider);
                }
                catch (VaultPasswordRefusedException ex) when (stretched is not null && ex.Reason == VaultPasswordRefusal.WrongPassword)
                {
                    throw new TswapException(AcceptPendingPasswordText);
                }
            }

            // Step 12: the pending private key. On a YubiKey password slot the password is part of the KDF, so a wrong
            // password and a damaged seal can't be told apart; a TPM or Secure Enclave already accepted the password.
            try
            {
                pendingPrivateKey = PendingSlotKeySeal.Unseal(sealedKey, kekSlot, pendingSlotId, pendingPublicKey, pendingTimes);
            }
            catch (TswapException)
            {
                throw new TswapException(backend == HardwareBackend.YubiKey && stretched is not null
                    ? AcceptPendingPasswordText
                    : PendingKeyUnsealFailedText(ctx.Prefix, VaultPasswordChoice.HardwareName(backend)));
            }

            // Step 13: K_v, from the approve file, its window bound into the wrap.
            vaultKey = RecoverySlotWrap.Unwrap(
                wrapped, ephemeralPublicKey, pendingPrivateKey,
                approve.KeyringFormatVersion, vaultId, approve.K, approveSlotId, aadSuffix: EnrolmentValidity.AadSuffix(approve.Times));

            // The approve file's vault-password copy and the target folder's own file are outside the wrap's associated
            // data: each must carry the key check of the K_v just unwrapped (no password needed), before anything is
            // written, so an edited copy is never planted in a folder and a folder of another key is never joined.
            if (approveVaultPassword is not null && !approveVaultPassword.KeyMatches(vaultKey))
                throw new TswapException(AcceptApproveVaultPasswordNotOfKeyText);
            var folderVaultPassword = targetStore?.ReadVaultPassword(vaultId);
            if (folderVaultPassword is not null && !folderVaultPassword.KeyMatches(vaultKey))
                throw new TswapException(AcceptFolderVaultPasswordNotOfKeyText);
            hasVaultPasswordData = approveVaultPassword is not null || folderVaultPassword is not null;

            // Step 14: the typed password opened the pending key, so it is the request's; it must be the vault's too.
            if (passwordFile is not null && !passwordFile.Verifies(vaultKey, stretched!))
                throw new TswapException(AcceptRequestPasswordDiffersText);

            // Step 15: the slot, the final config, and the save.
            machineSlot = MachineSlotWrap.Wrap(
                vaultKey, pendingPrivateKey, pendingPublicKey, pendingSlotId, kekSlot,
                approve.KeyringFormatVersion, vaultId, approve.K) with { HwBlob = pendingHwBlob };

            var existingSlots = approve.ExistingSlots.Select(dto => new Slot(
                SlotEnrolmentFileCodec.DecodeFixed(dto.SlotId, KeyringFormat.SlotIdSize, "approve file's existing slot id"),
                SlotEnrolmentFileCodec.DecodeFixed(dto.PublicKey, SlotKeyPair.KeySize, "approve file's existing slot public key"),
                SlotEnrolmentFileCodec.DecodeVariable(dto.Wrapped, "approve file's existing slot wrapped bytes"),
                dto.Kind,
                dto.HwBlob is null ? null : SlotEnrolmentFileCodec.DecodeVariable(dto.HwBlob, "approve file's existing slot hardware blob"))).ToList();

            finalKeyring = new TswapCore.Keyring.Keyring(
                approve.KeyringFormatVersion, vaultId, approve.K,
                existingSlots.Append(machineSlot).ToList());

            var finalConfig = config with
            {
                Keyring = Convert.ToBase64String(KeyringCodec.Encode(finalKeyring)),
                // Records which of finalKeyring's (now possibly several Machine-kind) slots is this
                // machine's own — see Config.KeyringSlotId's doc comment on why this stopped being
                // optional once a keyring can hold more than one machine's slot.
                KeyringSlotId = Convert.ToBase64String(pendingSlotId),
                PendingSlotId = null,
                PendingSlotPublicKey = null,
                PendingSlotHwBlob = null,
                PendingVaultPassword = null,
                PendingSlotSealedKey = null,
                PendingRequestCreatedAt = null,
                PendingRequestValidForSeconds = null,
            };

            var fileStore = ctx.Storage as IFileVaultStore;
            if (vaultDir is not null)
            {
                // The new slot goes straight into the shared folder's keyring (a union with what is
                // there; another vault's keyring there is refused), and config.json becomes this
                // machine's record-store config.
                if (fileStore is null)
                    throw new TswapException("'slot accept --vault-dir' needs a file-based config.");
                // Fix round 2: another vault's keyring there is refused before anything is written, the
                // config backup included, so a failed join leaves nothing behind. (The keyring save below
                // checks it again, against what is on disk at that moment.)
                KeyringUnion.RequireSameVault(
                    RecordVaultStore.ForFolder(vaultDir, finalConfig, fileStore.Owner, ctx.Time).ReadKeyring(), finalKeyring, "The shared folder's keyring");
                WriteMissingVaultPassword(targetStore!, approveVaultPassword);
                // As init --vault-dir (fix round 1, A6; order fix round 3): back up config.json, switch
                // it, and only then move secrets.json.enc aside, so a failed switch leaves the old vault.
                if (fileStore.Owner.FileExists(fileStore.ConfigFile))
                    c.Out.WriteLine($"Previous config backed up to: {fileStore.BackupConfig()}");
                new RecordVaultStore(fileStore.ConfigDir, fileStore.Owner, ctx.Time, c.Error).SaveConfig(finalConfig with
                {
                    Store = RecordVaultStore.StoreName,
                    VaultDir = vaultDir,
                    OriginId = RecordVaultStore.NewOriginId(),
                });
                if (fileStore.Owner.FileExists(fileStore.SecretsFile))
                    c.Out.WriteLine($"Previous secrets file moved to: {FileBackup.Move(fileStore.SecretsFile, ctx.Time.GetUtcNow().UtcDateTime, fileStore.Owner)}");
            }
            else if (ctx.Storage is RecordVaultStore recordStore)
            {
                // A record-store machine (joined with init --vault-dir) already shares the vault's folder:
                // the new slot goes into its keyring (a union), and no record is written.
                WriteMissingVaultPassword(recordStore, approveVaultPassword);
                ctx.Storage.SaveConfig(finalConfig);
            }
            else
            {
                // Owner decision 2026-11-02 (brief T16-S1 fix round 2): a machine without a vault gets a
                // record vault at <config dir>/vault, with the record-format marker, as plain init makes
                // it; a plain accept never writes a classic vault (which commands refuse) again.
                if (fileStore is null)
                    throw new TswapException("'slot accept' needs a file-based config.");
                var newVaultDir = Path.GetFullPath(Path.Combine(fileStore.ConfigDir, "vault"));
                InitCommand.RequireAbsentOrEmpty(ctx, fileStore.Owner, newVaultDir);
                InitCommand.CreateRecordVault(ctx, fileStore, finalConfig, newVaultDir, approveVaultPassword);
                c.Out.WriteLine($"Vault folder: {newVaultDir} (a record vault, record format {KeyringFormat.RecordFormatVersion}; empty until you add secrets or merge another copy's folder)");
            }
        }
        finally
        {
            ReleaseSecret(ctx, "kek-slot", kekSlot);
            ReleaseSecret(ctx, "pending-private-key", pendingPrivateKey);
            ReleaseSecret(ctx, "vault-key", vaultKey);
        }

        // Brief T74 D6 step 16, D8: the saved config's rename is on disk first; then the approve file read and every kept
        // one go (this machine has no pending request any more, so none of them can be used here again). Before the
        // receipt: a failed receipt write needs no approve file, and a receipt aliasing it can't survive the delete.
        if (ctx.Storage is IFileVaultStore acceptedStore)
            UnixDirectoryFsync.TryFsync(acceptedStore.ConfigDir);
        DeleteApproveFiles(ctx, path);

        // Brief T5 decision 1: the finished slot goes back to the approver as a receipt, so its
        // copy (and every copy taken from it afterwards) opens with this machine's device too.
        ctx.WriteOutputFile(receiptPath, SlotReceiptCodec.Serialize(
            new SlotReceipt(finalKeyring.FormatVersion, finalKeyring.VaultId, finalKeyring.K, machineSlot)));

        c.Out.WriteLine("\n✓ Slot accepted — this machine is now enrolled in the vault's keyring.");
        // The approve file's slot list is taken as it came (nothing binds it): say what this copy's keyring has now, in
        // 'tswap slots' terms. A vault folder's keyring is a union with what was there, so that one is counted.
        var nowSlots = KeyringAfterAccept(targetStore, finalKeyring).Slots;
        var recoverySlots = nowSlots.Count(s => s.Kind == SlotKind.Recovery);
        c.Out.WriteLine(
            $"Slots in this machine's local keyring copy: {nowSlots.Count} " +
            $"({nowSlots.Count - recoverySlots} machine, {(recoverySlots == 0 ? "no" : $"{recoverySlots}")} recovery)");
        if (recoverySlots == 0)
            c.Out.WriteLine(AcceptNoRecoverySlotText);
        // The approve file's vault-password copy can be dropped on the way as well as edited: a keyring with a slot
        // that needs the vault password, and no vault-password data from the approve file or the folder, says so.
        if (!hasVaultPasswordData && nowSlots.Any(SlotPassword.Requires))
            c.Out.WriteLine(AcceptNoVaultPasswordDataText);
        // Brief T24: keyed on where the keyring was written. A vault folder's keyring already has the new slot, for
        // every machine that shares it (true whether or not the folder is synced, which tswap can't know).
        if ((vaultDir ?? (ctx.Storage as RecordVaultStore)?.VaultDir) is { } folder)
        {
            c.Out.WriteLine($"\nThe new slot is in the keyring of the vault folder {folder}: every machine that shares that folder has it, with no merge.");
            c.Out.WriteLine(fromEnrol
                ? $"Receipt written to: {Validation.TerminalSafeLine(receiptPath)} ('slot enrol' has the host merge it next)."
                : $"Receipt written to: {Validation.TerminalSafeLine(receiptPath)} (only for a machine with its own copy of the vault, not this folder: there, run sudo {ctx.Prefix} slot merge <receipt-file>).");
            return 0;
        }
        if (fromEnrol)
        {
            c.Out.WriteLine($"\nReceipt written to: {Validation.TerminalSafeLine(receiptPath)} ('slot enrol' has the host merge it next).");
            return 0;
        }
        c.Out.WriteLine($"\nReceipt written to: {Validation.TerminalSafeLine(receiptPath)}");
        c.Out.WriteLine("Carry it back to the approving machine yourself (scp/USB/paste) and run there:");
        c.Out.WriteLine($"  sudo {ctx.Prefix} slot merge <receipt-file>");
        c.Out.WriteLine("Until then, only this machine's copy of the vault has the new slot.");
        return 0;
    }

    /// <summary>
    /// <c>slot accept</c>: this copy's keyring holds no recovery slot. Usual for a vault made without one; otherwise the
    /// approve file's slot list (which nothing binds) lost it on the way.
    /// </summary>
    internal const string AcceptNoRecoverySlotText =
        "Warning: this copy of the vault has no recovery slot. If 'tswap slots' on the approving machine shows one, " +
        "the approve file lost it on the way: don't rely on this copy alone.";

    /// <summary><c>slot accept</c>: the keyring has a password slot, and neither the approve file nor the folder had the vault's password data.</summary>
    internal const string AcceptNoVaultPasswordDataText =
        "Warning: this vault has a slot that needs the vault password, but the approve file brought no vault password " +
        "data and this machine has none. If the approving machine's vault has a password, the approve file lost that " +
        "data on the way: run 'slot request' and 'slot approve' again.";

    /// <summary>
    /// The keyring this machine has after <c>slot accept</c>: the vault folder's (a union with what was there), or
    /// <paramref name="written"/> for a new vault or when the folder's can't be read back (the join is already done).
    /// </summary>
    private static TswapCore.Keyring.Keyring KeyringAfterAccept(RecordVaultStore? targetStore, TswapCore.Keyring.Keyring written)
    {
        if (targetStore is null)
            return written;
        try
        {
            return targetStore.ReadKeyring();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return written; // the join is complete: whatever the read-back threw, the count falls back to what was written
        }
    }

    /// <summary><c>slot accept</c>: the approve file's vault-password copy fails its key check against the unwrapped <c>K_v</c>.</summary>
    internal const string AcceptApproveVaultPasswordNotOfKeyText =
        "The approve file's vault password data does not belong to the vault key the approve file carries, so the " +
        "approve file may have been altered. Have the request approved again. Nothing was changed.";

    /// <summary><c>slot accept</c>: the target folder's own vault-password file fails its key check against the unwrapped <c>K_v</c>.</summary>
    internal const string AcceptFolderVaultPasswordNotOfKeyText =
        "The vault folder's vault-password file does not belong to the vault key the approve file carries, so that " +
        "file or the approve file may have been altered. Restore the folder's vault-password file from another machine " +
        "or a backup, or have the request approved again. Nothing was changed.";

    /// <summary>Ruling 16: the TPM refused a password that passed the verifier at <c>slot accept</c>.</summary>
    internal const string AcceptRequestPasswordDiffersText = "The password typed at 'slot request' differs; run 'slot request' again.";

    /// <summary>
    /// Brief T17 ruling 16, at <c>slot accept</c>, before any password is asked for or hardware touched. For a
    /// password request (<see cref="Config.PendingVaultPassword"/>), the request's copy, the approve file's copy
    /// and the target folder's file (if any) must be byte-identical; the returned file is the one the password is
    /// checked against. Either way, the approve file's copy (decoded for this vault) is returned for a vault folder
    /// that has none yet.
    /// </summary>
    private static (VaultPasswordFile? ApproveFile, VaultPasswordFile? PasswordFile) CheckAcceptVaultPasswords(
        Config config, SlotApproveFile approve, RecordVaultStore? targetStore, byte[] vaultId, Slot pendingSlot)
    {
        var pending = config.PendingVaultPassword is null ? null : DecodePending(config.PendingVaultPassword, "vault-password file");
        if (pending is null && SlotPassword.Classify(pendingSlot) == SlotPasswordKind.Password)
            throw new TswapException(
                "Config is corrupted: this machine's pending slot request needs the vault password but has no copy of the " +
                "vault-password file. Run 'tswap slot request --password' again on this machine, and have it approved again.");
        var fromApprove = approve.VaultPassword is null
            ? null
            : SlotEnrolmentFileCodec.DecodeVariable(approve.VaultPassword, "approve file's vault-password file");
        var approveFile = fromApprove is null ? null : VaultPasswordFile.Decode(fromApprove, vaultId);
        if (pending is null)
            return (approveFile, null);

        var inTarget = targetStore?.ReadVaultPasswordBytes();
        if (fromApprove is null || !fromApprove.AsSpan().SequenceEqual(pending)
            || (inTarget is not null && !inTarget.AsSpan().SequenceEqual(pending)))
            throw new TswapException(
                "The vault-password files of this machine's slot request, the approve file" +
                (inTarget is null ? "" : " and the vault folder") + " differ (or the approve file has none), so the password " +
                "slot can't be accepted. Run 'slot request --password' again against the vault folder's current file, and " +
                "have it approved again. Nothing was changed.");
        return (approveFile, VaultPasswordFile.Decode(pending, vaultId));
    }

    /// <summary>Writes the approve file's <c>vault-password</c> file into a vault folder that has none.</summary>
    private static void WriteMissingVaultPassword(RecordVaultStore store, VaultPasswordFile? file)
    {
        if (file is not null && store.ReadVaultPasswordBytes() is null)
            store.WriteVaultPassword(file);
    }

    /// <summary>
    /// Fix round 1 (A5): on a machine joined to a shared record-store folder (<c>init --vault-dir</c>),
    /// a slot request keeps the machine's record-store fields (decision 1: pending-slot fields are
    /// machine fields), so <c>slot accept</c> later writes the new slot into the shared keyring.
    /// </summary>
    private static Config KeepRecordStoreFields(CommandContext ctx, Config request)
    {
        if (ctx.Storage is not RecordVaultStore store)
            return request;
        var current = store.LoadConfig();
        return request with
        {
            Store = current.Store, VaultDir = current.VaultDir, OriginId = current.OriginId, LastHlc = current.LastHlc,
            VaultId = current.VaultId, // brief T61 (R-8)
        };
    }

    /// <summary>A pending-request field of config.json, or an actionable "Config is corrupted" error.</summary>
    private static byte[] DecodePending(string base64, string what)
    {
        try
        {
            return Convert.FromBase64String(base64);
        }
        catch (FormatException)
        {
            throw new TswapException(
                $"Config is corrupted: the pending slot request's {what} is not valid base64. Run 'tswap slot request' again on this machine.");
        }
    }

    // --- slot add --yubikey (runs on this machine, adds to this machine's keyring) ---

    /// <summary>
    /// Brief T4 decision 5: adds a plugged-in YubiKey that has no slot yet to <b>this machine's</b>
    /// keyring as a one-key slot (<see cref="YubiKeySlotBlob"/>), so that key alone opens the
    /// vault. This is how a TPM vault on the router gets the owner's keys: plug each key into the
    /// router and run this. Sudo-gated like <c>slot approve</c>: it unlocks the vault and creates a
    /// new way to decrypt it. Unlocks by any slot; backs up <c>config.json</c> before writing, as
    /// <c>init</c> does. Other machines' keyring copies don't get the slot (v0, no sync).
    /// <para>YubiKey SDK stage 1, task 4b: a key that already has one-key slots is checked first
    /// (<see cref="Reenrol"/>): one that still opens the vault is refused as before; one whose slots all
    /// answer wrongly (reprogrammed by <c>yubikey setup --replace</c>) is enrolled again as a new slot,
    /// through another way in. A legacy pair slot doesn't count as a key's slot here: a key whose only
    /// slots are pair slots gets its first one-key slot.</para>
    /// </summary>
    private static int ExecuteAdd(CommandContext ctx, string[] args)
    {
        var (positional, withRecoveryKey) = SplitRecoveryKeyFlag(args);
        var addUsage = $"{ctx.Prefix} slot add --yubikey|--fido2|--tpm|{SecureEnclaveTouchChoice.Flags} [{Fido2SlotEnrolment.SerialFlag} <n>] {VaultPasswordChoice.Flags} [{RecoveryKeyFlag}] " +
                       $"({Fido2SlotEnrolment.SerialFlag} only with --fido2)";
        // Brief T24: the touch choice first (Split refuses a touch flag without --secure-enclave, or neither, or both).
        (positional, var requirePresence) = SecureEnclaveTouchChoice.Split(positional, addUsage);
        // Brief T17 ruling 15: --password / --no-password (neither: asked on a terminal).
        (positional, var passwordFlag) = VaultPasswordChoice.Split(positional, addUsage);
        // FIDO2 plan, task 6: --serial picks the FIDO2 key (Linux, macOS).
        (positional, var serial) = Fido2SlotEnrolment.SplitSerial(positional, addUsage);
        // Brief T74 D5: a 0.3.3 plain pending key is removed first, at the one point every backend passes.
        LegacyKeySweep.Run(ctx);
        // Exactly one device, before any read, prompt, hardware call or write.
        switch (positional)
        {
            case ["--fido2"]:
                return ExecuteAddFido2(ctx, serial, passwordFlag, withRecoveryKey);
            case ["--tpm"] when serial is null:
                return ExecuteAddHardware(ctx, HardwareBackend.Tpm, requirePresence: true, passwordFlag, withRecoveryKey);
            // Split guarantees a touch choice with --secure-enclave; the pattern keeps that local (review r1, GLM minor 4).
            case ["--secure-enclave"] when serial is null && requirePresence is { } presence:
                // Brief T11 decision 7: the --no-touch warning right after the argument checks, before any prompt or write.
                SecureEnclaveTouchChoice.WarnIfNoTouch(ctx.Console, presence);
                return ExecuteAddHardware(ctx, HardwareBackend.SecureEnclave, presence, passwordFlag, withRecoveryKey);
            case ["--yubikey"] when serial is null:
                break;
            default:
                throw new UsageException(addUsage);
        }
        var c = ctx.Console;

        var (config, keyring) = LoadKeyringForAdd(ctx);

        // Task 4b: every plugged-in key already has one-key slots (pair slots don't count): the one picked is
        // checked, and re-enrolled if none of its slots opens any more.
        var oneKeySlots = OneKeySlotsBySerial(keyring);
        var pluggedIn = ctx.YubiKeys.ListSerials();
        if (pluggedIn.Count > 0 && pluggedIn.All(oneKeySlots.ContainsKey))
        {
            var chosen = ctx.ChooseSerialAmong(pluggedIn);
            return Reenrol(ctx, config, keyring, chosen, oneKeySlots[chosen], passwordFlag, withRecoveryKey);
        }

        var vaultKey = UnlockForKeyringChange(ctx, config, keyring, withRecoveryKey, keyOnFirstLine: passwordFlag == true);

        // A first enrolment: only keys without a one-key slot are offered (task 4b: a key whose only slots are
        // legacy pair slots is one of them; a pair slot belongs to the pair, not to one key).
        var enrolled = oneKeySlots.Keys.ToHashSet();

        VaultPasswordChoice.Resolved? password = null;
        YubiKeySlotBlob blob;
        Slot newSlot;
        try
        {
            // Brief T17 ruling 15: a later password slot is checked against the verifier with K_v.
            password = VaultPasswordChoice.Resolve(ctx, passwordFlag, HardwareBackend.YubiKey, ctx.Storage as RecordVaultStore,
                vaultKey, keyring, "slot add --yubikey");
            var chosen = YubiKeySlotEnrolment.ChooseEligibleSerial(ctx, enrolled);
            (newSlot, blob) = YubiKeySlotEnrolment.EnrolAsSlot(ctx, chosen, vaultKey, keyring, password?.Stretched);
        }
        finally
        {
            password?.Dispose();
            ReleasedSecrets.Zero("slot add vault key", vaultKey);
        }

        var extended = SaveWithNewSlot(ctx, config, keyring, newSlot, password);

        c.Out.WriteLine($"\n✓ YubiKey {blob.Serial} added as its own slot — it now opens this vault alone.");
        if (password is not null)
            c.Out.WriteLine("It needs the vault password (or a running 'tswap agent') for every unlock.");
        YubiKeySlotEnrolment.PrintTouchPolicy(c, blob);
        PrintAddedSlotFooter(c, newSlot, extended);
        return 0;
    }

    /// <summary>
    /// FIDO2 plan, task 6: <c>slot add --fido2</c>, the FIDO2 twin of the first enrolment above. Refused before any
    /// unlock or key call without a terminal (the PIN is typed there) or with <c>--serial</c> on Windows. On Linux and
    /// macOS the key is picked (asked at the terminal when several are plugged in) and a key that already holds one of
    /// this vault's FIDO2 credentials is refused by the silent probe, before the vault is unlocked (final review: no PIN
    /// or touch spent); Windows can't list keys, so its exclude list refuses one after the unlock. Then the vault is
    /// unlocked, the key is offered a PIN when it has none, two key operations make the slot, and the keyring is
    /// written once, after both.
    /// </summary>
    private static int ExecuteAddFido2(CommandContext ctx, int? serial, bool? passwordFlag, bool withRecoveryKey)
    {
        var c = ctx.Console;
        // The refusals that need no vault (no terminal, --serial on Windows) come before the sudo check, as in init.
        var fido2 = Fido2SlotEnrolment.Require(ctx, serial);
        var (config, keyring) = LoadKeyringForAdd(ctx);
        Fido2KeyInfo? key = null;
        if (fido2.CanList)
        {
            key = Fido2SlotEnrolment.PickKey(ctx, serial)!;
            Fido2SlotEnrolment.RefuseIfEnrolled(fido2, key, Fido2SlotEnrolment.VaultFido2Slots(keyring));
        }

        var vaultKey = UnlockForKeyringChange(ctx, config, keyring, withRecoveryKey, keyOnFirstLine: passwordFlag == true);

        VaultPasswordChoice.Resolved? password = null;
        Fido2SlotBlob blob;
        Slot newSlot;
        try
        {
            password = VaultPasswordChoice.Resolve(ctx, passwordFlag, HardwareBackend.YubiKey, ctx.Storage as RecordVaultStore,
                vaultKey, keyring, "slot add --fido2");
            key = key is null ? Fido2SlotEnrolment.PickKey(ctx, serial) : Fido2SlotEnrolment.EnsurePin(ctx, key);
            (newSlot, blob) = Fido2SlotEnrolment.EnrolAsSlot(ctx, key, vaultKey, keyring, password?.Stretched);
        }
        finally
        {
            password?.Dispose();
            ReleasedSecrets.Zero("slot add vault key", vaultKey);
        }

        var extended = SaveWithNewSlot(ctx, config, keyring, newSlot, password);

        var name = Fido2SlotEnrolment.EnrolledName(fido2, key, blob);
        c.Out.WriteLine($"\n✓ {name} added as a FIDO2 slot — it now opens this vault alone, with its PIN and a touch.");
        if (password is not null)
            c.Out.WriteLine("It needs the vault password (or a running 'tswap agent') for every unlock.");
        Fido2SlotEnrolment.PrintResetWarning(c, name);
        PrintAddedSlotFooter(c, newSlot, extended);
        return 0;
    }

    /// <summary>
    /// Brief T24 (issue #309): <c>slot add --tpm</c> / <c>--secure-enclave</c> makes this machine's own TPM or Secure
    /// Enclave a slot of the vault it already opens, and this machine's own slot, as <c>recover</c> does but through any
    /// way in. In order, every refusal before the first write:
    /// <list type="number">
    /// <item>The arguments (<see cref="ExecuteAdd"/>), then the keyring and sudo (<see cref="LoadKeyringForAdd"/>), then the
    /// hardware for this OS (<see cref="HardwareServices.Enrolment"/>).</item>
    /// <item>A legacy pair own slot is refused: the chip as the own slot would make the unlock skip the pair here.</item>
    /// <item>The working-slot check (owner decision 2026-11-15), only for this machine's own slot of this backend
    /// (<see cref="VaultUnlocker.HardwareSlotOpens"/>): it opens, refused; the hardware answered and it didn't unwrap,
    /// dead, a new slot is added and the old one kept; anything thrown, refused (orchestrator ruling: never "dead").
    /// A password own slot needs the vault password for the check (a missing one is never "dead"); with
    /// <c>--recovery-key-stdin</c> the key is read first and the password from the next line, each once.</item>
    /// <item>The unlock (the recovery key already read, else any way in), the typed password against the verifier,
    /// the new slot's password (decided here unless the own slot needed it for the check; a first password while password
    /// slots exist without the folder's <c>vault-password</c> file is refused before any prompt), then one enrolment and
    /// one write (<see cref="NewSlotWrite.Save"/>).</item>
    /// </list>
    /// </summary>
    private static int ExecuteAddHardware(CommandContext ctx, HardwareBackend hardware, bool requirePresence, bool? passwordFlag,
        bool withRecoveryKey)
    {
        var c = ctx.Console;
        var name = VaultPasswordChoice.HardwareName(hardware);
        var flags = hardware == HardwareBackend.Tpm ? "--tpm" : SecureEnclaveTouchChoice.Flags;

        var (config, keyring) = LoadKeyringForAdd(ctx);
        // Throws a clear TswapException on an OS without this hardware, as slot request and recover do.
        var enrolment = HardwareServices.Enrolment(hardware, ctx.TestKey, ctx.OwnerScope, requirePresence, ctx.Console.Error);

        // A legacy pair own slot opens only through this machine's config: the chip as the own slot would make the
        // unlock skip it (Classify's "None" case), so the pair would stop opening the vault here.
        var own = VaultUnlocker.FindOwnMachineSlot(config, keyring);
        if ((config.Backend ?? HardwareBackend.YubiKey) == HardwareBackend.YubiKey
            && config.YubiKeySerials is { Count: > 0 } && !string.IsNullOrEmpty(config.RedundancyXor)
            && own is { HwBlob: null or [] })
            throw new TswapException(LegacyPairOwnSlotText(name, flags));

        var store = ctx.Storage as RecordVaultStore;
        if (passwordFlag == true && store is null)
            throw new TswapException(VaultPasswordChoice.NeedsRecordVaultText);
        var file = store?.ReadVaultPassword(keyring.VaultId);
        // Review r1 (GLM minor 1): the new slot's password is decided where it is first needed: before the check when the
        // own slot needs the password (the brief's step 5), else after the unlock (step 7, as slot add --yubikey does), so
        // a refusal of the check or of the unlock never follows a password question. Decided with this backend, so a TPM
        // password slot gets the lockout notice; then the first-password guard, before any password prompt: a first
        // password while password slots exist without the folder's file would strand them.
        var passwordOwnSlot = config.Backend == hardware && own is not null && SlotPassword.Classify(own) == SlotPasswordKind.Password;
        bool DecideNewSlotPassword()
        {
            var chosen = store is not null && VaultPasswordChoice.Decide(ctx, passwordFlag, hardware);
            if (chosen && file is null && keyring.Slots.Any(SlotPassword.Requires))
                throw new VaultPasswordUnavailableException(VaultPasswordMessages.MissingFile);
            return chosen;
        }
        var newSlotPassword = passwordOwnSlot && DecideNewSlotPassword();

        StretchedPassword? typed = null;
        StretchedPassword? asked = null;
        byte[]? recoveryKey = null;
        byte[]? vaultKey = null;
        VaultPasswordFile? newFile = null;
        Slot newSlot;
        var slotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
        try
        {
            if (config.Backend == hardware && own is not null)
            {
                var shortId = ShortId.Of(own.SlotId);
                if (passwordOwnSlot)
                {
                    if (file is null)
                        throw new VaultPasswordUnavailableException(VaultPasswordMessages.MissingFile);
                    if (withRecoveryKey)
                        recoveryKey = ReadRecoveryKey(ctx, keyring, keyOnFirstLine: true);
                    else if (c.IsInputRedirected)
                        throw new VaultPasswordUnavailableException(OwnSlotNeedsPasswordText(name, shortId));
                    typed = VaultPasswordChoice.AskUnverified(ctx, file, store!.VaultDir);
                }
                // A with-touch Secure Enclave slot costs one Touch ID prompt for the check.
                if (hardware == HardwareBackend.SecureEnclave && config.RequiresTouch != false)
                    c.Out.WriteLine($"Checking whether this Mac's Secure Enclave slot {shortId} still opens the vault (Touch ID or password).");
                CheckOwnHardwareSlot(ctx, config, hardware, name, flags, shortId, typed);
            }

            // Stdin is never read again once the recovery key is in hand (UnlockForKeyringChange would read it again).
            vaultKey = recoveryKey is not null
                ? RecoveryKeyUnlock.Unlock(keyring, recoveryKey)
                : UnlockForKeyringChange(ctx, config, keyring, withRecoveryKey, keyOnFirstLine: passwordFlag == true);
            if (typed is not null && !file!.Verifies(vaultKey, typed))
                throw new TswapException(
                    $"This machine's {name} slot isn't added: the vault password didn't match this vault's (checked against the " +
                    "vault's password verifier). Nothing was changed.");
            if (!passwordOwnSlot)
                newSlotPassword = DecideNewSlotPassword();

            // The new slot's password: the one typed for the check, else the vault's (checked with K_v), else the first.
            var slotPassword = newSlotPassword ? typed : null;
            if (newSlotPassword && slotPassword is null)
            {
                if (file is not null)
                    slotPassword = asked = VaultPasswordChoice.AskExisting(ctx, file, vaultKey, store!.VaultDir);
                else
                {
                    (asked, newFile) = VaultPasswordChoice.CreateNew(ctx, vaultKey, keyring.VaultId, $"slot add {flags}");
                    slotPassword = asked;
                }
            }

            newSlot = NewSlotWrite.EnrolOwnSlot(enrolment, vaultKey, keyring, slotId, slotPassword);
        }
        finally
        {
            typed?.Dispose();
            asked?.Dispose();
            if (recoveryKey is not null)
                ReleasedSecrets.Zero("typed recovery key", recoveryKey);
            if (vaultKey is not null)
                ReleasedSecrets.Zero("slot add vault key", vaultKey);
        }

        var extended = keyring with { Slots = [.. keyring.Slots, newSlot] };
        var newConfig = NewSlotWrite.AsOwnSlot(config with { Keyring = Convert.ToBase64String(KeyringCodec.Encode(extended)) },
            hardware, slotId, requirePresence);
        newConfig = SecurityWarnings.Acknowledge(newConfig, [Convert.ToBase64String(slotId)]);
        NewSlotWrite.Save(ctx, newConfig, newFile);

        c.Out.WriteLine($"\n✓ This machine's {name} added as its own slot — it now opens this vault alone.");
        if (hardware == HardwareBackend.SecureEnclave)
            c.Out.WriteLine(SecureEnclaveTouchChoice.Summary(requirePresence));
        if (newSlotPassword)
            c.Out.WriteLine("It needs the vault password (or a running 'tswap agent') for every unlock.");
        NewSlotWrite.PrintSharingFooter(ctx, newSlot, extended);
        return 0;
    }

    /// <summary>
    /// Brief T24's working-slot check of this machine's own <paramref name="hardware"/> slot. Opens: refused. The hardware
    /// answered and the slot didn't unwrap: one stderr line, and the caller adds a new slot. Anything the hardware throws
    /// is refused with <see cref="OwnSlotUncheckedText"/> (orchestrator ruling: a lockout, a stripped header, an object
    /// that no longer loads are not a definite "dead"), except a wrong typed password (<see cref="VaultPasswordChoice.WrongPasswordText"/>)
    /// and the refusals that are no hardware answer (no password, a
    /// cancelled prompt, a failed owner switch), which pass as thrown.
    /// </summary>
    private static void CheckOwnHardwareSlot(CommandContext ctx, Config config, HardwareBackend hardware, string name, string flags,
        string shortId, StretchedPassword? typed)
    {
        bool opens;
        try
        {
            opens = ctx.Unlocker.HardwareSlotOpens(config, typed is null ? null : typed.Clone);
        }
        catch (VaultPasswordRefusedException e) when (e.Reason == VaultPasswordRefusal.WrongPassword)
        {
            // The password typed for the check (and the new slot) is wrong: its own refusal, as the brief says.
            throw new TswapException(VaultPasswordChoice.WrongPasswordText, e.ExitCode);
        }
        catch (TswapException e) when (e is not (VaultPasswordUnavailableException or VaultPasswordCancelledException or OwnerSwitchException))
        {
            throw new TswapException(OwnSlotUncheckedText(e.Message, name, shortId, flags), e.ExitCode);
        }
        if (opens)
            throw new TswapException(WorkingHardwareSlotText(name, shortId));
        ctx.Console.Error.WriteLine(OwnSlotDeadLine(name, shortId));
    }

    /// <summary>
    /// <c>slot add</c>'s checks before any unlock: the vault has a keyring that takes YubiKey slots (readable from
    /// config.json without K_v, so refused before sudo, any unlock or touch: security review of T4), then sudo.
    /// </summary>
    private static (Config Config, TswapCore.Keyring.Keyring Keyring) LoadKeyringForAdd(CommandContext ctx)
    {
        var config = ctx.Storage.LoadConfig();
        if (config.Keyring is null)
            throw new TswapException(
                "This vault has no keyring, so it has no slots to add one to. Only keyring vaults " +
                "('tswap init', or 'tswap init --yubikey', 'tswap init --fido2', '--tpm' or '--secure-enclave') take extra slots.");
        byte[] keyringBytes;
        try
        {
            keyringBytes = Convert.FromBase64String(config.Keyring);
        }
        catch (FormatException)
        {
            throw new TswapException("Config is corrupted: Keyring is not valid base64. Restore config.json from backup.");
        }
        RequireKeyringThatTakesYubiKeySlots(KeyringCodec.Decode(keyringBytes));

        // Same threat model as approve: a new slot is a new way to decrypt K_v. Before any unlock.
        ctx.RequireSudo("slot add");

        return (config, KeyringCodec.Decode(keyringBytes));
    }

    /// <summary>
    /// <c>slot add</c>'s one write: the keyring with <paramref name="newSlot"/> appended, its posture acknowledged (an
    /// OTP slot's is explained by the caller; a FIDO2 slot has none), config.json backed up first, and a first password
    /// slot's vault-password file before the keyring that needs it. Returns the extended keyring.
    /// </summary>
    private static TswapCore.Keyring.Keyring SaveWithNewSlot(CommandContext ctx, Config config, TswapCore.Keyring.Keyring keyring,
        Slot newSlot, VaultPasswordChoice.Resolved? password)
    {
        var extended = keyring with { Slots = [.. keyring.Slots, newSlot] };
        var newConfig = config with { Keyring = Convert.ToBase64String(KeyringCodec.Encode(extended)) };
        // Brief T7 item 5: the new slot's posture is explained by the caller, so it is acknowledged; the
        // other slots keep what was acknowledged before.
        newConfig = SecurityWarnings.Acknowledge(newConfig, [Convert.ToBase64String(newSlot.SlotId)]);

        // Backed up first, the way init backs up a vault it replaces; a first password's file before the keyring.
        NewSlotWrite.Save(ctx, newConfig, password?.NewFile);
        return extended;
    }

    private static void PrintAddedSlotFooter(IConsole c, Slot newSlot, TswapCore.Keyring.Keyring extended)
    {
        PrintFingerprint(c, "New slot", newSlot.PublicKey);
        c.Out.WriteLine($"Slots in this machine's keyring: {extended.Slots.Count}");
        c.Out.WriteLine("Only this machine's keyring has the new slot: other machines' copies don't (no sync in v0).");
    }

    /// <summary>
    /// Task 4b: each key's one-key OTP slots (decodable OTP blobs), in keyring order; legacy pair slots are left out, and
    /// so are FIDO2 slots (FIDO2 plan, task 2: <c>slot add --fido2</c> checks a key's FIDO2 slots itself).
    /// </summary>
    internal static Dictionary<int, List<(Slot Slot, YubiKeySlotBlob Blob)>> OneKeySlotsBySerial(TswapCore.Keyring.Keyring keyring)
    {
        Dictionary<int, List<(Slot Slot, YubiKeySlotBlob Blob)>> bySerial = [];
        foreach (var slot in keyring.Slots.Where(s => s.Kind == SlotKind.Machine))
        {
            if (YubiKeySlotKinds.Classify(slot.HwBlob) is not YubiKeySlotKind.Otp(var blob))
                continue;
            if (!bySerial.TryGetValue(blob.Serial, out var slots))
                bySerial[blob.Serial] = slots = [];
            slots.Add((slot, blob));
        }
        return bySerial;
    }

    /// <summary>Brief T24: this machine's own TPM / Secure Enclave slot still opens the vault (owner decision 2026-11-15).</summary>
    internal static string WorkingHardwareSlotText(string hardware, string shortId) =>
        $"This machine's {hardware} already has a working slot in this vault (slot {shortId} still opens it), so there is " +
        $"nothing to add. Each machine needs only one {hardware} slot.";

    /// <summary>Brief T24: making the chip this machine's own slot would stop a legacy pair own slot opening here.</summary>
    internal static string LegacyPairOwnSlotText(string hardware, string flags) =>
        "This machine's own slot is a legacy YubiKey pair slot, which opens only through this machine's config. Making " +
        $"the {hardware} this machine's slot would stop the pair opening the vault here, so nothing was changed. Give each " +
        "YubiKey its own slot first (sudo tswap slot add --yubikey, once per key), then make the " +
        $"{hardware} this machine's own slot with the recovery key: sudo tswap recover {flags} --recovery-key-stdin.";

    /// <summary>Brief T24: the own password slot can't be checked without the vault password, and there is no way to read it.</summary>
    internal static string OwnSlotNeedsPasswordText(string hardware, string shortId) =>
        $"This machine's {hardware} slot {shortId} needs the vault password to check whether it still works. It is read " +
        "at a terminal (or, with --recovery-key-stdin, on the line after the recovery key), and stdin is not a terminal " +
        "here. Run this at a terminal. Nothing was changed.";

    /// <summary>
    /// Brief T24 (orchestrator ruling): the own slot's check threw (busy, unreachable, a damaged blob, a lockout, a chip
    /// that was cleared or replaced): no definite answer, so nothing is added. <paramref name="recoverFlags"/> are the
    /// chip's flags for <c>recover</c>.
    /// </summary>
    internal static string OwnSlotUncheckedText(string error, string hardware, string shortId, string recoverFlags) =>
        $"{error} This machine's {hardware} slot {shortId} couldn't be checked, so no new slot is added. If this machine's " +
        $"{hardware} was cleared or replaced, sudo tswap recover {recoverFlags} --recovery-key-stdin makes it this machine's " +
        "own slot again. Nothing was changed.";

    /// <summary>Brief T24: the one stderr line for a dead own slot (the hardware answered, the slot didn't unwrap).</summary>
    internal static string OwnSlotDeadLine(string hardware, string shortId) =>
        $"This machine's {hardware} slot {shortId} no longer opens this vault (the {hardware} answered, but its key no " +
        "longer unwraps the slot); adding a new one. The old slot is kept.";

    /// <summary>The refusal for a key one of whose slots still opens the vault (task 4b: checked, not assumed).</summary>
    internal static string WorkingSlotText(int serial) =>
        $"YubiKey {serial} already has a working slot in this vault (one of its slots still opens it), so there is nothing to " +
        "enrol again. To add another key, plug in a YubiKey that has no slot yet; each key needs only one slot.";

    /// <summary>
    /// YubiKey SDK stage 1, task 4b: <c>slot add --yubikey</c> for a key that already has one-key slots.
    /// <list type="number">
    /// <item>Slot 2's state is read once: empty points to <c>yubikey setup</c> (nothing is challenged).</item>
    /// <item>Whether the new slot gets the vault password is decided, and the vault password is asked once, at the
    /// terminal, before any challenge, when a step is known to need it (one of this key's slots, or the new slot);
    /// otherwise the unlock asks for it at most once, only if it needs it. The one value serves every step.</item>
    /// <item>The liveness check challenges the key against each of its slots, the remembered one first, and stops at
    /// the first that opens: then it is refused as before. A key that is busy, unplugged or doesn't answer aborts with
    /// the device's text. Only when every slot answers wrongly is the key re-enrolled.</item>
    /// <item>The vault is opened without this key (another key, a legacy pair slot through its other key, the chip, the
    /// agent, or <c>--recovery-key-stdin</c>); a new slot is enrolled exactly as a first enrolment's; the keyring is
    /// written once; the new slot is remembered on this machine (a failed write is a note).</item>
    /// </list>
    /// The old slots are kept: keyrings merge as a union, so a deleted slot would come back from another copy.
    /// </summary>
    private static int Reenrol(CommandContext ctx, Config config, TswapCore.Keyring.Keyring keyring, int serial,
        List<(Slot Slot, YubiKeySlotBlob Blob)> slots, bool? passwordFlag, bool withRecoveryKey)
    {
        var c = ctx.Console;
        var store = ctx.Storage as RecordVaultStore;
        var remembered = ctx.RememberedSlots;

        // Read once, before any challenge: a setup that failed to program may have left slot 2 empty.
        if (ctx.YubiKeys.GetSlot2State(serial) == Slot2State.Empty)
            throw new TswapException(
                $"Slot 2 of YubiKey {serial} isn't set up for challenge-response, so none of its slots can open this vault. " +
                $"Run `{ctx.Prefix} yubikey setup` (with --touch or --no-touch) to program it, then run this again. Nothing was changed.");
        var ordered = VaultUnlocker.RememberedFirst(keyring, slots, serial, remembered);

        if (passwordFlag == true && store is null)
            throw new TswapException(VaultPasswordChoice.NeedsRecordVaultText);
        var newSlotPassword = store is not null && VaultPasswordChoice.Decide(ctx, passwordFlag, HardwareBackend.YubiKey);

        StretchedPassword? typed = null;
        StretchedPassword? askedByUnlock = null;
        (byte[] Salt, VaultPasswordParams Params)? firstPasswordFile = null;
        byte[]? vaultKey = null;
        byte[]? recoveryKey = null;
        try
        {
            var file = store?.ReadVaultPassword(keyring.VaultId);
            var keySlotNeedsPassword = ordered.Any(s => s.Blob.RequiresPassword);
            var passwordNeeded = keySlotNeedsPassword || newSlotPassword;
            // Fix round: a slot of this key needs the vault password but the vault-password file is missing: no
            // password typed now could be checked against those slots (a freshly salted one would make a live slot
            // look dead), whatever the new slot gets.
            if (keySlotNeedsPassword && file is null)
                throw new VaultPasswordUnavailableException(VaultPasswordMessages.MissingFile);
            // Brief T32 (#320): only the new slot was to get the password, but other slots need the missing file: a
            // freshly salted one would lock them out. Refused before the recovery key, any password prompt and the
            // liveness challenges; --no-password still re-enrols.
            if (newSlotPassword)
                VaultPasswordChoice.RefuseFirstPasswordWithoutFile(file, keyring);
            // Fix round (controller ruling): with --recovery-key-stdin, stdin carries the recovery key on its first
            // line and, when needed, the vault password on the next, as a first enrolment reads them.
            if (withRecoveryKey)
                recoveryKey = ReadRecoveryKey(ctx, keyring, keyOnFirstLine: passwordNeeded);
            if (passwordNeeded)
            {
                if (c.IsInputRedirected && !withRecoveryKey)
                    throw new VaultPasswordUnavailableException(
                        $"YubiKey {serial} {(newSlotPassword ? "is to be enrolled with the vault password" : "has a slot that needs the vault password")}, " +
                        "which is read at a terminal (or, with --recovery-key-stdin, on the line after the recovery key), and stdin is " +
                        "not a terminal here. Run this at a terminal. Nothing was changed.");
                if (file is not null)
                    typed = VaultPasswordChoice.AskUnverified(ctx, file, store!.VaultDir);
                else
                {
                    var (stretched, salt, p) = VaultPasswordChoice.AskNew(ctx, "slot add --yubikey");
                    typed = stretched;
                    firstPasswordFile = (salt, p);
                }
            }

            c.Out.WriteLine(
                $"\nYubiKey {serial} has {ordered.Count} slot(s) in this vault: checking whether one still opens it before enrolling " +
                $"it again. If the key needs a touch, expect up to {ordered.Count} for the check, plus 2 if the key is re-enrolled.");
            string? noAnswer = null;
            foreach (var (slot, blob) in ordered)
            {
                bool opens;
                try
                {
                    opens = ctx.Unlocker.YubiKeySlotOpens(keyring, slot, blob, blob.RequiresPassword ? typed!.Clone : null);
                }
                catch (TswapException e) when (e is not OwnerSwitchException)
                {
                    noAnswer ??= e.Message; // busy, unplugged, a touch that timed out: no usable answer
                    continue;
                }
                if (opens)
                    throw new TswapException(WorkingSlotText(serial) + YubiKeySlotEnrolment.UnreachableNote(ctx));
            }
            if (noAnswer is not null)
                throw new TswapException($"{noAnswer} YubiKey {serial}'s slots couldn't all be checked, so it isn't enrolled again. Nothing was changed.");

            // Every slot answered wrongly: open the vault another way. The slot that opened it is remembered only after
            // the keyring write (round 2: an abort before it leaves the machine-local hint file as it was).
            (byte[] VaultId, int Serial, byte[] SlotId)? openedBy = null;
            var unlockUsedPassword = false;
            VaultPasswordProvider prompt = () =>
            {
                StretchedPassword handed;
                if (typed is not null)
                    handed = typed.Clone();
                else
                {
                    askedByUnlock ??= TerminalPasswordProvider.For(ctx, config)();
                    handed = askedByUnlock.Clone();
                }
                unlockUsedPassword = true; // only once there is a password (a refused prompt typed nothing)
                return handed;
            };
            try
            {
                vaultKey = withRecoveryKey
                    ? RecoveryKeyUnlock.Unlock(keyring, recoveryKey!)
                    : ctx.UnlockExcluding(config, serial, prompt, (id, s, slotId) => openedBy = (id, s, slotId));
            }
            catch (TswapException e) when (!withRecoveryKey && e is not OwnerSwitchException and not VaultPasswordCancelledException)
            {
                throw new TswapException(NoOtherWayInText(ctx, serial, e.Message, unlockUsedPassword), e.ExitCode);
            }

            // The typed password is checked against the vault's verifier whatever opened the vault (a password slot
            // that opened proves it as well; the verifier also covers the agent, the chip, the recovery key, and a
            // password-free slot tried after the password pass).
            // Final review (owner decision): a typed password that fails the verifier stops the command whatever the new
            // slot gets; with a mistyped password, this key's password slots can't be told dead from alive.
            if (typed is not null && file is not null && !file.Verifies(vaultKey, typed))
                throw new TswapException(
                    $"YubiKey {serial} isn't enrolled again: the vault password didn't match this vault's (checked against the " +
                    "vault's password verifier), so tswap can't tell whether its slot(s) that need the password still open the " +
                    "vault. Nothing was changed.");

            var (newSlot, blob2) = YubiKeySlotEnrolment.EnrolAsSlot(ctx, serial, vaultKey, keyring, newSlotPassword ? typed : null);
            var newFile = firstPasswordFile is { } f ? VaultPasswordFile.Create(vaultKey, keyring.VaultId, typed!, f.Salt, f.Params) : null;

            var extended = keyring with { Slots = [.. keyring.Slots, newSlot] };
            var newConfig = config with { Keyring = Convert.ToBase64String(KeyringCodec.Encode(extended)) };
            newConfig = SecurityWarnings.Acknowledge(newConfig, [Convert.ToBase64String(newSlot.SlotId)]);
            if (ctx.Storage is IFileVaultStore fileStore && fileStore.Owner.FileExists(fileStore.ConfigFile))
                c.Out.WriteLine($"\nPrevious config backed up to: {fileStore.BackupConfig()}");
            if (newFile is not null)
                store!.WriteVaultPassword(newFile);
            ctx.Storage.SaveConfig(newConfig); // the keyring, written once

            c.Out.WriteLine(
                $"\n✓ YubiKey {serial} re-enrolled as a new slot (fingerprint {SlotFingerprint.Compute(newSlot.PublicKey)}); its old " +
                $"slot(s) no longer open and are kept (`{ctx.Prefix} slots` lists them as other slots of this key).");
            if (newSlotPassword)
                c.Out.WriteLine("It needs the vault password (or a running 'tswap agent') for every unlock.");
            YubiKeySlotEnrolment.PrintTouchPolicy(c, blob2);
            c.Out.WriteLine($"Slots in this machine's keyring: {extended.Slots.Count}");
            c.Out.WriteLine("Only this machine's keyring has the new slot: other machines' copies don't (no sync in v0).");

            // Hints, written after the keyring: the way in the unlock used (silently, as an unlock does), then the new
            // slot; a failure of the latter is a note, never a failed re-enrolment.
            if (openedBy is { } way)
                remembered.TryRemember(way.VaultId, way.Serial, way.SlotId);
            if (remembered.TryRemember(keyring.VaultId, serial, newSlot.SlotId) is { } failure)
                c.Error.WriteLine($"Note: couldn't remember YubiKey {serial}'s new slot on this machine ({failure}); its next unlock " +
                    "here may cost an extra challenge.");
            return 0;
        }
        finally
        {
            typed?.Dispose();
            askedByUnlock?.Dispose();
            if (recoveryKey is not null)
                ReleasedSecrets.Zero("typed recovery key", recoveryKey);
            if (vaultKey is not null)
                ReleasedSecrets.Zero("slot add vault key", vaultKey);
        }
    }

    /// <summary>Task 4b: no other way in opened the vault, so the key can't be re-enrolled; names every way.</summary>
    private static string NoOtherWayInText(CommandContext ctx, int serial, string unlockError, bool passwordWasTried) =>
        $"YubiKey {serial}'s slot(s) in this vault no longer open (it was probably reprogrammed), so it can be enrolled again, " +
        "but only once the vault opens another way, and none did" +
        (passwordWasTried ? " (the vault password may have been mistyped: a slot that needs it was the only other way in that was tried)" : "") +
        $": {unlockError} Ways in: another enrolled YubiKey, a legacy pair slot whose two keys are plugged in and don't include " +
        $"this key, this machine's TPM or Secure Enclave slot, a running `{ctx.Prefix} agent` (it holds the vault key), or the " +
        $"recovery key with --recovery-key-stdin. If none is left, `{ctx.Prefix} recover --yubikey` with the recovery key is the " +
        "fallback. Nothing was changed.";

    // --- slot merge (runs on the approving machine, or any copy of the vault) ---

    /// <summary>Largest file <c>slot merge</c> reads (a receipt or a config.json), in bytes.</summary>
    internal const int MaxMergeFileSize = 1024 * 1024;

    /// <summary>
    /// Brief T5 decision 1 (issue #190): adds to this machine's keyring every slot of
    /// <c>&lt;file&gt;</c> that it doesn't have yet. The file is a receipt from <c>slot accept</c>
    /// or another copy's <c>config.json</c> of the same vault.
    /// <list type="bullet">
    /// <item><b>Union only:</b> nothing is removed or replaced. A slot whose id is here already
    /// must be byte-identical (slots never change once written), else the merge is refused.</item>
    /// <item><b>Checked:</b> the keyring format version, vault id and k must match this vault's;
    /// a version 2 keyring here is refused with the message <c>slot add</c> gives.</item>
    /// <item><b>The guard:</b> a slot is added without asking only if this machine approved it
    /// (an <see cref="Config.ApprovedSlots"/> entry with the same slot id, public key and hardware-blob hash; the entry
    /// is removed once merged). Every other new slot is shown by fingerprint and confirmed on a
    /// terminal, or needs <c>--yes</c>; without either the merge is refused and nothing is
    /// written. The other copy's own <c>ApprovedSlots</c> are never read.</item>
    /// <item>Sudo, and an unlock of this vault (a merged slot is a new way to decrypt it), as for
    /// <c>slot add</c>. <c>config.json</c> is backed up before the write. Idempotent: a merge that
    /// adds nothing writes nothing.</item>
    /// </list>
    /// </summary>
    private static int ExecuteMerge(CommandContext ctx, string[] args)
    {
        var usage = $"{ctx.Prefix} slot merge <receipt> [--yes] [{RecoveryKeyFlag}]";
        // Brief T28: --staged <id> --expect <sha256> reads the receipt from the staging folder.
        var stagedUsage = $"{ctx.Prefix} {StagedMergeForm}";
        var (stagedArgs, stagedId, expect) = SplitStaged(args, stagedUsage);
        var (rest, withRecoveryKey) = SplitRecoveryKeyFlag(stagedArgs);
        var (positional, yes) = CliArgs.TakeFlag(rest, "--yes", stagedId is null ? usage : stagedUsage);
        if (stagedId is not null && (positional.Length != 0 || withRecoveryKey))
            throw new UsageException(stagedUsage +
                "\n--staged takes no file and no --recovery-key-stdin: the receipt is the staged one, and the vault opens with this machine's hardware.");
        if (stagedId is null && (positional.Length != 1 || positional[0].StartsWith("--")))
            throw new UsageException(usage);
        var path = stagedId is null ? positional[0] : "";
        // Brief T27: a '-' receipt is read from stdin, which then can't carry the recovery key too.
        if (path == StdioPath && withRecoveryKey)
            throw new UsageException(usage + StdinCarriesOneText("receipt"));
        var c = ctx.Console;

        // Brief T74 D5: a 0.3.3 plain pending key is removed first. Before the sudo check by design: a sweep only removes a
        // key, so it loosens nothing (without write access to config.json it refuses, and the docs say to use sudo).
        LegacyKeySweep.Run(ctx);
        // config.json is not secret: refuse what can never take a slot before sudo or any unlock.
        var config = ctx.Storage.LoadConfig();
        if (config.Keyring is null)
            throw new TswapException(
                "This vault has no keyring, so it has no slots to merge into. Only keyring vaults " +
                "('tswap init', or 'tswap init --yubikey', '--tpm' or '--secure-enclave') take extra slots.");
        var keyring = DecodeKeyringOrCorrupt(config);
        RequireKeyringThatTakesYubiKeySlots(keyring);

        ctx.RequireSudo("slot merge");

        var (incoming, source) = stagedId is not null
            ? ReadMergeText(ReadStaged(ctx, stagedId, expect!, ReceiptFileName, "receipt", "merged").Text,
                Path.Combine(StagedFolder(ctx, stagedId), ReceiptFileName), ctx.Prefix)
            : path == StdioPath
                ? ReadMergeText(ReadStdinFile(ctx, "slot merge", "receipt"), "stdin", ctx.Prefix)
                : ReadMergeFile(path, ctx.Prefix);
        if (incoming.FormatVersion != keyring.FormatVersion)
            throw new TswapException(
                $"The {source} is for a keyring format version {incoming.FormatVersion}; this vault's is version " +
                $"{keyring.FormatVersion}. Only slots of the same vault and version can be merged.");
        if (!incoming.VaultId.AsSpan().SequenceEqual(keyring.VaultId) || incoming.K != keyring.K)
            throw new TswapException(
                $"The {source} belongs to another vault (its vault id or k differs from this vault's). " +
                "Nothing was merged; check that you picked the file for this vault.");

        List<Slot> newSlots = [];
        foreach (var slot in incoming.Slots)
        {
            var here = keyring.Slots.FirstOrDefault(s => s.SlotId.AsSpan().SequenceEqual(slot.SlotId))
                ?? newSlots.FirstOrDefault(s => s.SlotId.AsSpan().SequenceEqual(slot.SlotId));
            if (here is not null)
            {
                if (!SameSlot(here, slot))
                    throw new TswapException(
                        $"Slot {ShortId.Of(slot.SlotId)} in the {source} differs from the slot with the same id here. Slots never " +
                        "change once written, so one of the copies is damaged or was tampered with. Nothing was merged.");
                continue;
            }
            if (slot.Kind == SlotKind.Machine)
            {
                if (slot.HwBlob is null)
                    throw new TswapException(
                        $"Slot {ShortId.Of(slot.SlotId)} in the {source} has no hardware blob, so no device could open it from " +
                        "this copy. Nothing was merged.");
                SlotReceiptCodec.ValidateHwBlob(slot.HwBlob, source);
            }
            newSlots.Add(slot);
        }

        if (newSlots.Count == 0)
        {
            c.Out.WriteLine($"Nothing to merge: every slot in the {source} is already in this machine's keyring.");
            return 0;
        }

        var approvedHere = config.ApprovedSlots ?? [];
        bool IsApproved(Slot s) => s.Kind == SlotKind.Machine && approvedHere.Any(a => Matches(a, s));
        var unapproved = newSlots.Where(s => !IsApproved(s)).ToList();

        if (unapproved.Count > 0 && !yes && c.IsInputRedirected)
            throw new TswapException(
                $"The {source} has {unapproved.Count} slot(s) this machine did not approve:\n" +
                string.Join("\n", unapproved.Select(s => "  " + DescribeSlot(s))) +
                "\nAdding a slot gives whoever holds its device a way to open this vault. Compare each fingerprint with " +
                "the one shown when that slot was created, then run this again on a terminal to confirm each one, or " +
                "pass --yes. Nothing was merged.");

        // A merged slot is a new way to decrypt K_v: prove this vault opens here first.
        var vaultKey = UnlockForKeyringChange(ctx, config, keyring, withRecoveryKey);
        CryptographicOperations.ZeroMemory(vaultKey);

        List<Slot> toAdd = [];
        foreach (var slot in newSlots)
        {
            if (IsApproved(slot))
            {
                c.Out.WriteLine($"Adding approved slot: {DescribeSlot(slot)}");
                toAdd.Add(slot);
            }
            else if (yes)
            {
                c.Out.WriteLine($"Adding slot (--yes): {DescribeSlot(slot)}");
                toAdd.Add(slot);
            }
            else
            {
                c.Out.WriteLine($"\nThis machine did not approve: {DescribeSlot(slot)}");
                if (YesNo.Ask(c.Out.Write, c.ReadLine, "Add it to this vault? Compare the fingerprint first.", defaultAnswer: null))
                    toAdd.Add(slot);
                else
                    c.Out.WriteLine("Skipped.");
            }
        }

        if (toAdd.Count == 0)
        {
            c.Out.WriteLine("\nNo slots added; this machine's keyring is unchanged.");
            return 0;
        }

        var merged = keyring with { Slots = [.. keyring.Slots, .. toAdd] };
        var remaining = approvedHere.Where(a => !toAdd.Any(s => Matches(a, s))).ToList();
        var newConfig = config with
        {
            Keyring = Convert.ToBase64String(KeyringCodec.Encode(merged)),
            ApprovedSlots = remaining.Count == 0 ? null : remaining,
        };

        if (ctx.Storage is IFileVaultStore fileStore && fileStore.Owner.FileExists(fileStore.ConfigFile))
        {
            var backup = fileStore.BackupConfig();
            c.Out.WriteLine($"\nPrevious config backed up to: {backup}");
        }
        ctx.Storage.SaveConfig(newConfig);

        c.Out.WriteLine($"\n✓ Merged {toAdd.Count} slot(s) into this machine's keyring ({merged.Slots.Count} slots now).");
        c.Out.WriteLine("Copies of the vault taken from this machine from now on open with those devices too.");
        return 0;
    }

    /// <summary>
    /// Reads a merge input: a receipt (it has <c>ReceiptFormatVersion</c>) or a config.json (it has
    /// <c>Keyring</c>). Returns the incoming keyring (a receipt becomes a one-slot keyring) and a
    /// name for messages.
    /// </summary>
    private static (TswapCore.Keyring.Keyring Keyring, string Source) ReadMergeFile(string path, string prefix)
    {
        if (!File.Exists(path))
            throw new TswapException($"File not found: {Validation.TerminalSafeLine(path)}");
        if (new FileInfo(path).Length > MaxMergeFileSize)
            throw new TswapException($"{Validation.TerminalSafeLine(path)} is too large to be a slot receipt or a config.json (over {MaxMergeFileSize} bytes).");
        return ReadMergeText(File.ReadAllText(path), path, prefix);
    }

    /// <summary>
    /// <see cref="ReadMergeFile"/>'s parse of the text <paramref name="json"/>; <paramref name="path"/> names where it came
    /// from in messages (a path, or <c>stdin</c> for brief T27's <c>slot merge -</c>).
    /// </summary>
    private static (TswapCore.Keyring.Keyring Keyring, string Source) ReadMergeText(string json, string path, string prefix)
    {

        System.Text.Json.Nodes.JsonObject? root;
        try
        {
            root = System.Text.Json.Nodes.JsonNode.Parse(json) as System.Text.Json.Nodes.JsonObject;
        }
        catch (System.Text.Json.JsonException ex)
        {
            throw new TswapException($"{Validation.TerminalSafeLine(path)} is not valid JSON: {Validation.TerminalSafeLine(ex.Message)}");
        }

        if (root is not null && root.ContainsKey(nameof(SlotReceiptFile.ReceiptFormatVersion)))
        {
            var receipt = SlotReceiptCodec.Deserialize(json);
            return (new TswapCore.Keyring.Keyring(receipt.KeyringFormatVersion, receipt.VaultId, receipt.K, [receipt.Slot]), "slot receipt");
        }

        if (root is not null && root.ContainsKey(nameof(Config.Keyring)))
        {
            Config? other;
            try
            {
                other = System.Text.Json.JsonSerializer.Deserialize(json, TswapJsonContext.Default.Config);
            }
            catch (System.Text.Json.JsonException ex)
            {
                throw new TswapException($"{Validation.TerminalSafeLine(path)} is not a valid config.json: {Validation.TerminalSafeLine(ex.Message)}");
            }
            if (other?.Keyring is null)
                throw new TswapException($"{Validation.TerminalSafeLine(path)} has no keyring to merge from.");
            return (DecodeKeyringOrCorrupt(other, "the other copy's config.json"), "other copy's config.json");
        }

        if (root is not null && RecordVaultConfig(json) is { } record)
        {
            var folder = record.VaultDir is null ? "" : $" ({Validation.TerminalSafeLine(record.VaultDir)})";
            throw new TswapException(
                $"{Validation.TerminalSafeLine(path)} is a record vault's config.json, which holds no slots: they are in its vault folder{folder}. " +
                $"Copy that folder here and run 'sudo {prefix} vault merge <the copied folder>'.");
        }

        throw new TswapException(
            $"{Validation.TerminalSafeLine(path)} is neither a slot receipt (from 'slot accept') nor a keyring vault's config.json.");
    }

    /// <summary>
    /// A record vault's machine config (<c>Store</c> "records" or a <c>VaultDir</c>), or null. A pending
    /// 'slot request' config has neither, so it keeps the generic refusal.
    /// </summary>
    private static Config? RecordVaultConfig(string json)
    {
        Config? config;
        try
        {
            config = System.Text.Json.JsonSerializer.Deserialize(json, TswapJsonContext.Default.Config);
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
        return config is { Store: RecordVaultStore.StoreName } or { VaultDir: not null } ? config : null;
    }

    internal static TswapCore.Keyring.Keyring DecodeKeyringOrCorrupt(Config config, string what = "config.json")
    {
        try
        {
            return KeyringCodec.Decode(Convert.FromBase64String(config.Keyring!));
        }
        catch (FormatException)
        {
            throw new TswapException($"Keyring in {what} is not valid base64. Restore it from backup.");
        }
        catch (TswapException ex) when (KeyringCodec.IsMalformed(ex))
        {
            throw new TswapException($"The keyring in {what} can't be read: {ex.Message}. Restore {what} from a backup or another copy.");
        }
    }

    /// <summary>True when <paramref name="slot"/> is a machine slot this machine approved (T5's merge guard).</summary>
    internal static bool IsApproved(IEnumerable<ApprovedSlot> approved, Slot slot) =>
        slot.Kind == SlotKind.Machine && approved.Any(a => Matches(a, slot));

    internal static bool Matches(ApprovedSlot approved, Slot slot)
    {
        try
        {
            // Slot id, public key AND the hardware blob it was approved with (security review):
            // a receipt with another device's blob is not this approval.
            return approved.HwBlobSha256 is not null && slot.HwBlob is not null
                && Convert.FromBase64String(approved.SlotId).AsSpan().SequenceEqual(slot.SlotId)
                && Convert.FromBase64String(approved.PublicKey).AsSpan().SequenceEqual(slot.PublicKey)
                && CryptographicOperations.FixedTimeEquals(
                    Convert.FromHexString(approved.HwBlobSha256), SHA256.HashData(slot.HwBlob));
        }
        catch (FormatException)
        {
            return false; // a damaged entry approves nothing
        }
    }

    private static bool SameSlot(Slot a, Slot b) => KeyringUnion.SameSlot(a, b);

    /// <summary>
    /// One line naming a slot for a merge: kind, device, fingerprint. A FIDO2 slot is "YubiKey N, FIDO2" (its model when
    /// the serial is unknown; FIDO2 plan, task 2). Every YubiKey blob here passed <see cref="SlotReceiptCodec.ValidateHwBlob"/>.
    /// </summary>
    internal static string DescribeSlot(Slot slot)
    {
        var device = slot.Kind == SlotKind.Recovery
            ? "recovery slot"
            : YubiKeySlotKinds.Classify(slot.HwBlob) switch
            {
                YubiKeySlotKind.Otp(var otp) => $"YubiKey {otp.Serial}",
                YubiKeySlotKind.Fido2(var fido2) => $"{Fido2SlotBlob.DisplayName(fido2.Serial, fido2.Aaguid)}, FIDO2",
                YubiKeySlotKind.NeedsNewerTswap(var error) => throw new TswapException(error),
                YubiKeySlotKind.Corrupt(var error) => throw new TswapException(error),
                _ => "TPM / Secure Enclave machine slot",
            };
        return $"slot {ShortId.Of(slot.SlotId)} ({device}), fingerprint {SlotFingerprint.Compute(slot.PublicKey)}";
    }

    /// <summary>
    /// The OTP blob of a slot request (or this machine's pending one): never a FIDO2 slot's, which
    /// <see cref="SlotEnrolmentFileCodec"/> refuses before this is reached (FIDO2 plan, task 2); a damaged or newer
    /// blob throws its parser's text, as <see cref="YubiKeySlotBlob.Decode"/> does.
    /// </summary>
    private static YubiKeySlotBlob RequestedOtpBlob(byte[] hwBlob) => YubiKeySlotKinds.Classify(hwBlob) switch
    {
        YubiKeySlotKind.Otp(var blob) => blob,
        YubiKeySlotKind.Fido2 => throw new TswapException(SlotEnrolmentFileCodec.Fido2SlotNotEnrolledText),
        YubiKeySlotKind.NeedsNewerTswap(var error) => throw new TswapException(error),
        YubiKeySlotKind.Corrupt(var error) => throw new TswapException(error),
        _ => YubiKeySlotBlob.Decode(hwBlob), // not a TSYK blob: throws "wrong magic" or "truncated", as before
    };

    // --- the '-' forms of approve and merge (brief T27) ---

    /// <summary>The file argument of <c>slot approve</c> and <c>slot merge</c> that means stdin or stdout.</summary>
    internal const string StdioPath = "-";

    /// <summary>Largest file a <c>-</c> argument reads from stdin, in bytes (UTF-8).</summary>
    internal const int MaxStdinFileSize = 1024 * 1024;

    /// <summary>The usage note for a <c>-</c> input given with <see cref="RecoveryKeyFlag"/>.</summary>
    private static string StdinCarriesOneText(string what) =>
        $" ('-' reads the {what} from stdin, and stdin can carry only one of them: the {what} or the recovery key)";

    /// <summary>
    /// Brief T27: the file a <c>-</c> argument names, read from stdin: refused when stdin is a terminal and when it is
    /// larger than <see cref="MaxStdinFileSize"/> (nothing past that is read). The caller parses it as it would the file.
    /// </summary>
    private static string ReadStdinFile(CommandContext ctx, string command, string what)
    {
        if (!ctx.Console.IsInputRedirected)
            throw new TswapException(
                $"{command}: '-' reads the {what} from stdin, and stdin is a terminal here. Pipe the file in, or name it.");
        return ReadBoundedStdin(ctx, command, what);
    }

    /// <summary>All of stdin, refused past <see cref="MaxStdinFileSize"/> (nothing past that is read); brief T28's <c>slot stage put</c> too.</summary>
    private static string ReadBoundedStdin(CommandContext ctx, string command, string what)
    {
        var buffer = new char[MaxStdinFileSize + 1];
        var read = ctx.Console.In.ReadBlock(buffer, 0, buffer.Length);
        // A UTF-8 character is at least one byte, so more characters than the limit is more bytes too.
        if (read > MaxStdinFileSize || System.Text.Encoding.UTF8.GetByteCount(buffer, 0, read) > MaxStdinFileSize)
            throw new TswapException($"{command}: stdin is larger than 1 MiB, so it is not a {what}. Nothing was changed.");
        return new string(buffer, 0, read);
    }

    /// <summary>
    /// Brief T27: the console of <c>slot approve &lt;request&gt; -</c>, whose stdout is the approve file: every human
    /// line (<see cref="Out"/>, password echo) goes to the original stderr instead.
    /// </summary>
    private sealed class HumanLinesToStderrConsole(IConsole inner) : IConsole
    {
        public TextWriter Out => inner.Error;
        public TextWriter Error => inner.Error;
        public TextReader In => inner.In;
        public bool IsInputRedirected => inner.IsInputRedirected;
        // Brief T34 (#331): true on purpose. Out is the original stderr and stdout carries the file, so nothing may treat
        // this console as a full terminal (guided questions and 'slot enrol' ask only when stdout is a terminal).
        public bool IsOutputRedirected => true;
        public string? ReadLine() => inner.ReadLine();
        public string ReadPassword(TextWriter? echo = null) => inner.ReadPassword(echo ?? inner.Error);
        public string? ReadLineWithoutEcho() => inner.ReadLineWithoutEcho();
        // No colours: on a terminal they are escape sequences written to stdout.
        public void SetForeground(ConsoleColor colour) { }
        public void ResetColor() { }
    }

    // --- the recovery key (brief T5 decision 3, issue #187) ---

    /// <summary>The only way to hand tswap the recovery private key: this flag, and the key on stdin.</summary>
    internal const string RecoveryKeyFlag = "--recovery-key-stdin";

    /// <summary>
    /// Removes <see cref="RecoveryKeyFlag"/> (at most once) from <paramref name="args"/>. Anything
    /// else that mentions a recovery key (<c>--recovery-key &lt;value&gt;</c>,
    /// <c>--recovery-key-stdin=&lt;value&gt;</c>) is left in place, so the caller's usage check refuses
    /// it: the key is never taken from argv.
    /// </summary>
    internal static (string[] Remaining, bool WithRecoveryKey) SplitRecoveryKeyFlag(string[] args)
    {
        var count = args.Count(a => a == RecoveryKeyFlag);
        var rest = args.Where(a => a != RecoveryKeyFlag).ToArray();
        // A repeated flag stays in the rest once, which the caller's usage check rejects.
        return count > 1 ? ([.. rest, RecoveryKeyFlag], true) : (rest, count == 1);
    }

    /// <summary>
    /// Unlocks for a keyring change: this machine's hardware (<see cref="CommandContext.Unlock"/>),
    /// or, with <paramref name="withRecoveryKey"/>, the recovery key from stdin
    /// (<see cref="UnlockWithRecoveryKey"/>). The caller zeroes the returned <c>K_v</c>.
    /// </summary>
    /// <param name="keyOnFirstLine">Brief T17: the key is the first line of stdin only (a <c>--password</c>
    /// enrolment reads the vault password from the lines after it).</param>
    internal static byte[] UnlockForKeyringChange(CommandContext ctx, Config config, TswapCore.Keyring.Keyring keyring, bool withRecoveryKey, bool keyOnFirstLine = false) =>
        withRecoveryKey ? UnlockWithRecoveryKey(ctx, keyring, keyOnFirstLine) : ctx.Unlock(config);

    /// <summary>
    /// Reads the recovery private key from stdin (refused when stdin is a terminal: typing it would
    /// show it) and recovers <c>K_v</c> from the keyring's recovery slot. Every bad key ends in
    /// <see cref="RecoveryKeyUnlock.FailureMessage"/>. The key bytes are zeroed here.
    /// </summary>
    internal static byte[] UnlockWithRecoveryKey(CommandContext ctx, TswapCore.Keyring.Keyring keyring, bool keyOnFirstLine = false)
    {
        var recoveryKey = ReadRecoveryKey(ctx, keyring, keyOnFirstLine);
        try
        {
            return RecoveryKeyUnlock.Unlock(keyring, recoveryKey);
        }
        finally
        {
            ReleasedSecrets.Zero("typed recovery key", recoveryKey);
        }
    }

    /// <summary>
    /// The recovery private key from stdin (refused when the keyring has no recovery slot or stdin is a terminal);
    /// the caller zeroes it. Split out of <see cref="UnlockWithRecoveryKey"/> for task 4b, which reads it before asking
    /// the vault password from the next line.
    /// </summary>
    internal static byte[] ReadRecoveryKey(CommandContext ctx, TswapCore.Keyring.Keyring keyring, bool keyOnFirstLine)
    {
        if (!keyring.Slots.Any(s => s.Kind == SlotKind.Recovery))
            throw new TswapException(RecoveryKeyUnlock.NoRecoverySlotMessage);
        if (!ctx.Console.IsInputRedirected)
            throw new TswapException(
                "The recovery key is read from stdin only, and stdin is a terminal here (typing the key would show it). " +
                $"Instead, {RecoveryKeyUnlock.SourceHint(ctx.Prefix)}");
        return RecoveryKeyUnlock.ReadKey(ctx.Console.In, keyOnFirstLine);
    }

    /// <summary>
    /// A version 2 keyring's slots carry no hardware blob, and their AEAD binds version 2, so it can
    /// never hold a one-key YubiKey slot without re-wrapping every slot (which needs every device).
    /// Refused with what to do instead; the vault keeps working with its existing slots.
    /// </summary>
    internal static void RequireKeyringThatTakesYubiKeySlots(TswapCore.Keyring.Keyring keyring)
    {
        if (keyring.FormatVersion < KeyringFormat.KeyringFormatVersion)
            throw new TswapException(
                $"This vault's keyring is format version {keyring.FormatVersion}, made before keyring slots could carry " +
                "their hardware's own parameters, so it cannot take a new YubiKey, FIDO2, TPM or Secure Enclave slot. It " +
                "keeps working with its existing slots; to give it new slots, create a new vault with 'tswap init' and move " +
                "the secrets across.");
    }

    /// <summary>
    /// Prints the fingerprint (issue #122, <see cref="SlotFingerprint"/>) of a public key shown
    /// during enrolment, then a note: purely informational, not a gated confirmation prompt.
    /// Without <paramref name="note"/>, the v0 lines (not load-bearing — see that type's doc
    /// comment): true by hand, where the hand-carried file is the trust boundary. Brief T34
    /// (#337.2-3): <c>slot enrol</c>'s steps pass their own note, each element one printed line.
    /// </summary>
    internal static void PrintFingerprint(IConsole c, string label, byte[] publicKey, string[]? note = null)
    {
        c.Out.WriteLine($"{label} fingerprint: {SlotFingerprint.Compute(publicKey)}");
        if (note is not null)
        {
            foreach (var line in note)
                c.Out.WriteLine(line);
            return;
        }
        c.Out.WriteLine("(Not load-bearing in v0 — hand-carrying this file yourself is the trust");
        c.Out.WriteLine(" boundary — but worth reading aloud/comparing for extra assurance.)");
    }
}
