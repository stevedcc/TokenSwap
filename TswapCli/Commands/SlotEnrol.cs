using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using TswapCli.Ssh;
using TswapCore;
using TswapCore.Keyring;

namespace TswapCli.Commands;

/// <summary>
/// Brief T34 test seam of <c>slot enrol</c>'s local file access: called with the path just before each local read of
/// <c>request.json</c> and <c>receipt.json</c>, each write of <c>approve.json</c> (after the Enter, in interactive mode;
/// brief T56), and each enrolment-folder delete (the folder's path), so a test can make that access fail.
/// </summary>
public sealed class EnrolFileSeams
{
    public Action<string>? BeforeLocalAccess { get; init; }
}

/// <summary>
/// Brief T27 (issue #191): <c>slot enrol --via &lt;destination&gt;</c>, run on the joining machine: the four hand-carried
/// steps with approve and merge carried over SSH (<see cref="CommandContext.Ssh"/>). In order: the argument and machine
/// state checks; a pre-flight <c>--version</c> on the host; <c>slot request</c> here, into the enrolment folder
/// <c>&lt;config dir&gt;/enrol/&lt;8 hex of the slot id&gt;/</c>; approve on the host; <c>slot accept</c> here; merge on the
/// host (never <c>--yes</c>: the host adds only the slot it approved). It stops at the first failed step and says what
/// is left; the folder is kept on any failure and deleted on success. No remote output is ever echoed in a failure
/// message (only the host's sanitised <c>--version</c> line): a partial approve file is a way into the vault for whoever
/// can open this machine's pending request (its key is sealed under the slot's own KEK_slot since brief T74).
/// <para>Brief T28: two modes. <c>--batch</c> is T27's: <c>sudo -n</c>, the files on the session's stdin and stdout
/// (<c>slot approve - -</c>, <c>slot merge -</c>), no prompt on the host. The default, interactive, needs a terminal
/// here: the files travel through the host's staging folder on batch-form calls without sudo (<c>slot stage</c>), and
/// approve and merge run with <c>--staged &lt;id&gt; --expect &lt;sha256&gt;</c> on a terminal of their own
/// (<see cref="Ssh.ISshTransport.RunInteractive"/>, <c>ssh -t</c>) under plain <c>sudo</c>, so sudo and the vault can ask
/// there. <c>--expect</c> binds the files this machine sends; the approve file coming back is bound by the fingerprint
/// the person compares and confirms with Enter. Every run ends its SSH session
/// (<see cref="Ssh.ISshTransport.EndSession"/>).</para>
/// </summary>
public sealed partial class SlotCommand
{
    private const string EnrolFolderName = "enrol";
    private const string RequestFileName = "request.json";
    private const string ApproveFileName = "approve.json";
    private const string ReceiptFileName = "receipt.json";

    /// <summary>The program on the host: words that need no quoting in POSIX sh, cmd or PowerShell.</summary>
    [GeneratedRegex(@"^[A-Za-z0-9_./:\\-]+$")]
    private static partial Regex RemoteProgramPattern();

    /// <summary>The help form of <c>slot enrol</c>, shared by <see cref="Forms"/> and its own usage.</summary>
    private static string EnrolForm =>
        $"slot enrol --via <user@host> [--tpm|{SecureEnclaveTouchChoice.Flags}] {VaultPasswordChoice.Flags} " +
        "[--vault-dir <folder>] [--remote-tswap <path>] [--no-remote-sudo] [--fresh] [--batch]";

    private static string EnrolUsage(CommandContext ctx) => $"{ctx.Prefix} {EnrolForm}";

    /// <summary>The refusal of an interactive <c>enrol</c> without a local terminal.</summary>
    internal const string NeedsTerminalText =
        "slot enrol needs a terminal here, because the host's sudo and vault may ask for a password. In a script, add " +
        "--batch (the host then must need no password: docs/multi-machine.md#enrolling-over-ssh). Nothing was changed.";

    /// <summary>
    /// Brief T34 (#337.2): the interactive request's note under this machine's slot fingerprint (instead of the v0 lines:
    /// here the check that counts is the approve file's fingerprint, confirmed at the Enter).
    /// </summary>
    internal static readonly string[] EnrolInteractiveFingerprintNote =
    [
        "(The host shows this fingerprint too when it approves. The check that guards",
        " the enrolment is the approve file's fingerprint, before you press Enter here.)",
    ];

    /// <summary>Brief T34 (#337.2): the batch request's note; the host's approve prints the fingerprint on stderr, relayed labelled.</summary>
    internal static string[] EnrolBatchFingerprintNote(string via) =>
    [
        "(The host shows this fingerprint too when it approves,",
        $" on a line starting [{via}].)",
    ];

    /// <summary>Brief T34 (#337.5, the owner's words): what the Enter gate says to anything but an empty line.</summary>
    internal const string EnterGateRetryText = "Nothing was typed in, just press Enter (what you typed was not shown or used).";

    private static int ExecuteEnrol(CommandContext ctx, string[] args)
    {
        var usage = EnrolUsage(ctx);
        // --- the arguments: every refusal slot request would make with the same flags, before anything else ---
        (args, var requirePresence) = SecureEnclaveTouchChoice.Split(args, usage);
        (args, var passwordFlag) = VaultPasswordChoice.Split(args, usage);
        (args, var via) = TakeOption(args, "--via", usage);
        (args, var vaultDir) = TakeOption(args, "--vault-dir", usage);
        (args, var remoteProgram) = TakeOption(args, "--remote-tswap", usage);
        (args, var noRemoteSudo) = TakeFlag(args, "--no-remote-sudo", usage);
        (args, var fresh) = TakeFlag(args, "--fresh", usage);
        (args, var batch) = TakeFlag(args, "--batch", usage);
        (args, var tpm) = TakeFlag(args, "--tpm", usage);
        (args, var secureEnclave) = TakeFlag(args, "--secure-enclave", usage);
        if (args.Length != 0 || via is null || (tpm && secureEnclave))
            throw new UsageException(usage);
        if (via.Length == 0 || via.StartsWith('-') || via.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch)))
            throw new UsageException(usage +
                "\n--via names the SSH destination (user@host): one word, not empty, not starting with '-', no spaces or control characters.");
        remoteProgram ??= "tswap";
        if (remoteProgram.StartsWith('-') || !RemoteProgramPattern().IsMatch(remoteProgram))
            throw new UsageException(usage +
                "\n--remote-tswap names the program on the host: letters, digits and _ . / : \\ - only, not starting with '-'.");
        HardwareBackend? backend = tpm ? HardwareBackend.Tpm : secureEnclave ? HardwareBackend.SecureEnclave : null;
        if (backend is { } hardware)
            HardwareServices.Enrolment(hardware, ctx.TestKey, ctx.OwnerScope, requirePresence ?? true); // refuses an OS without it
        // Brief T28: the interactive default hands the host's commands this terminal; a script says --batch.
        if (!batch && (ctx.Console.IsInputRedirected || ctx.Console.IsOutputRedirected))
            throw new TswapException(NeedsTerminalText);
        // Brief T74 D10: a 0.3.3 plain pending key is removed first, whatever happens next.
        LegacyKeySweep.Run(ctx);

        var c = ctx.Console;
        var fileStore = ctx.Storage as IFileVaultStore ?? throw new TswapException("'slot enrol' needs a file-based config.");
        var enrolRoot = Path.Combine(fileStore.ConfigDir, EnrolFolderName);
        var hostTswap = noRemoteSudo ? remoteProgram : $"sudo {remoteProgram}";

        // --- the machine's state, from its config and the enrolment folders, before any SSH call ---
        var existing = fileStore.Owner.FileExists(fileStore.ConfigFile) ? ctx.Storage.LoadConfig() : null;
        string? folder = null;
        if (existing?.PendingSlotId is { } pendingId && !fresh)
        {
            // Brief T74 D10: a 0.3.3 request (its plain key is gone), a damaged pending request, then the kept request's
            // window, before anything else is checked or any SSH call.
            if (existing.PendingSlotSealedKey is null)
                throw new TswapException(LegacyPendingText(ctx.Prefix));
            RequirePendingValid(PendingSeal(existing).Times, ctx.Time.GetUtcNow(), ctx.Prefix);
            var kept = EnrolmentFolder(enrolRoot, DecodePending(pendingId, "slot id"));
            if (!File.Exists(Path.Combine(kept, RequestFileName)))
                throw new TswapException(
                    "This machine has a pending slot request that 'slot enrol' has no files for. If you still have its request file, " +
                    "finish it by hand (slot approve on the vault's machine, then slot accept here); otherwise, or to start over, " +
                    $"run '{ctx.Prefix} slot enrol ... --fresh'.");
            if (!PendingMatches(existing, backend, requirePresence, passwordFlag))
                throw new TswapException(
                    $"This machine's pending enrolment is for {PendingDevice(existing, qualified: true)}, not what this command names. " +
                    "Run the same command without those flags to continue it, or add --fresh to start over.");
            c.Out.WriteLine($"Continuing the pending enrolment of {PendingDevice(existing)} kept in {kept} (run with --fresh to start over).");
            folder = kept;
        }

        // Brief T34 (T27 ruling 10): --password's refusals of the vault folder come before the pre-flight's SSH call. Request
        // reads the folder again itself; only the checks are wanted here.
        if (folder is null && passwordFlag == true)
            CryptographicOperations.ZeroMemory(ReadRequestVaultPassword(ctx, vaultDir).Bytes);

        var run = new EnrolRun(ctx, via, remoteProgram, hostTswap, noRemoteSudo);
        try
        {
            return batch
                ? EnrolInBatch(run, folder, enrolRoot, fileStore, backend, requirePresence, passwordFlag, vaultDir, fresh)
                : EnrolInteractively(run, folder, enrolRoot, fileStore, backend, requirePresence, passwordFlag, vaultDir, fresh);
        }
        finally
        {
            // A9: the shared connection (if any) closes with the run, success or failure.
            ctx.Ssh.EndSession(via);
        }
    }

    /// <summary>What every step of one <c>enrol</c> run needs: the context, the destination and the host's program.</summary>
    private sealed record EnrolRun(CommandContext Ctx, string Via, string RemoteProgram, string HostTswap, bool NoRemoteSudo);

    /// <summary>
    /// Brief T27's flow (<c>--batch</c>): approve and merge on the SSH session's stdin and stdout under <c>sudo -n</c>, no
    /// prompt on the host. Its messages are T27's.
    /// </summary>
    private static int EnrolInBatch(EnrolRun run, string? folder, string enrolRoot, IFileVaultStore fileStore, HardwareBackend? backend,
        bool? requirePresence, bool? passwordFlag, string? vaultDir, bool fresh)
    {
        var (ctx, via, remoteProgram, hostTswap, noRemoteSudo) = run;
        var c = ctx.Console;
        string[] remotePrefix = noRemoteSudo ? [remoteProgram] : ["sudo", "-n", remoteProgram];

        // --- 1. pre-flight: the host runs tswap without a prompt ---
        string[] versionArgs = [.. remotePrefix, "--version"];
        var preflightFailure = PreflightFailure(ctx, via, versionArgs, out _);
        if (preflightFailure is not null)
            throw new TswapException(
                $"Couldn't run tswap on {via} over SSH (`{string.Join(' ', versionArgs)}` {preflightFailure}). Nothing was changed. " +
                $"Check that ssh {via} works and that the remote command runs there without a prompt " +
                "(docs/multi-machine.md#enrolling-over-ssh); or carry the files by hand (slot request, approve, accept, merge).");

        // --- 2. request, here ---
        if (RequestStep(ctx, folder, enrolRoot, backend, requirePresence, passwordFlag, vaultDir, fresh, EnrolBatchFingerprintNote(via))
            is not { } kept)
            return 1;
        folder = kept;
        var (device, publicKey, requestFile, approveFile, receiptFile) = Paths(ctx, folder);

        TswapException ApproveFailed(string reason) => new(
            $"The host didn't approve the request ({reason}). This machine's pending request is kept; nothing was added on " +
            $"{via}. Fix the cause above and run the same '{ctx.Prefix} slot enrol' again (it continues from the kept request), or " +
            $"carry {requestFile} to the host and run '{hostTswap} slot approve - - < request.json > approve.json' there, then " +
            $"'{ctx.Prefix} slot accept approve.json' here.");
        TswapException MergeFailed(string reason) => new(
            $"This machine has its copy of the vault, but {via} didn't add the slot ({reason}), so the host's own keyring " +
            $"doesn't know it yet. Carry {receiptFile} to the host and run '{hostTswap} slot merge - < receipt.json' there. Running " +
            "'slot enrol' again would start a new enrolment; the kept receipt is the way to finish this one.");

        // --- 3. approve, on the host: the request on its stdin, the approve file on its stdout ---
        if (ReadLocal(ctx, requestFile, out var request) is { } requestUnreadable)
            throw ApproveFailed(requestUnreadable);
        var approveFailure = RunApprove(ctx, via, [.. remotePrefix, "slot", "approve", "-", "-"], request, approveFile, out var notSaved);
        if (notSaved is not null)
            throw new TswapException(ApproveNotSavedText(notSaved, via, ctx.Prefix));
        if (approveFailure is not null)
            throw ApproveFailed(approveFailure);

        // --- 4. accept, here ---
        if (AcceptStep(run, fileStore, vaultDir, approveFile, receiptFile, approveText: null, cleanNote: null, interactive: false) is false)
            return Enrolled(ctx, via, device, publicKey, folder);

        // --- 5. merge, on the host: the receipt on its stdin; never --yes ---
        if (ReadLocal(ctx, receiptFile, out var receipt) is { } receiptUnreadable)
            throw MergeFailed(receiptUnreadable);
        var mergeFailure = Remote(ctx, via, [.. remotePrefix, "slot", "merge", "-"], receipt, out var merge) switch
        {
            { } transport => transport,
            _ when merge!.ExitCode != 0 => $"exit code {merge.ExitCode}",
            _ => null,
        };
        if (mergeFailure is not null)
            throw MergeFailed(mergeFailure);
        // The host's merge output, labelled as the host's.
        c.Out.WriteLine();
        SshRelay.WriteLines(c.Out, via, Encoding.UTF8.GetString(merge!.Stdout));

        return Enrolled(ctx, via, device, publicKey, folder);
    }

    /// <summary>
    /// Brief T28's default flow: the files travel through the host's staging folder on batch-form calls without sudo
    /// (<c>slot stage</c>), and approve and merge run on a terminal of their own (<c>ssh -t</c>) under plain <c>sudo</c>, so
    /// sudo's password, the vault's password and a touch at the host work there. <c>--expect</c> binds what this machine
    /// sends (A1); the approve file coming back is bound by the fingerprint the person compares, then confirms (A3).
    /// </summary>
    private static int EnrolInteractively(EnrolRun run, string? folder, string enrolRoot, IFileVaultStore fileStore,
        HardwareBackend? backend, bool? requirePresence, bool? passwordFlag, string? vaultDir, bool fresh)
    {
        var (ctx, via, remoteProgram, hostTswap, noRemoteSudo) = run;
        var c = ctx.Console;
        string[] plain = [remoteProgram];
        string[] elevated = noRemoteSudo ? [remoteProgram] : ["sudo", remoteProgram];

        // --- 1. pre-flight, without sudo ---
        string[] versionArgs = [.. plain, "--version"];
        var preflightFailure = PreflightFailure(ctx, via, versionArgs, out var hostVersion);
        if (preflightFailure is not null)
            throw new TswapException(
                $"Couldn't run tswap on {via} over SSH (`{string.Join(' ', versionArgs)}` {preflightFailure}). Nothing was changed. " +
                $"Check that ssh {via} works and that tswap is on the SSH session's PATH there (or give --remote-tswap its full path).");
        // A10: an older host answers 'slot stage' with a usage error; every step's failure then says which versions met.
        var versionNote = VersionNote(hostVersion);

        // --- 2. request, here ---
        if (RequestStep(ctx, folder, enrolRoot, backend, requirePresence, passwordFlag, vaultDir, fresh, EnrolInteractiveFingerprintNote)
            is not { } kept)
            return 1;
        folder = kept;
        var (device, publicKey, requestFile, approveFile, receiptFile) = Paths(ctx, folder);
        var id = Path.GetFileName(folder);
        var clean = $"{remoteProgram} slot stage {id} clean";
        var cleanSentence = $" The host's staging folder may be left; remove it with '{clean}' there.";

        TswapException ApproveFailed(string reason) => new(
            $"The host didn't approve the request ({reason}){versionNote}. This machine's pending request is kept; nothing was added on " +
            $"{via}. Fix the cause above and run the same '{ctx.Prefix} slot enrol' again (it continues from the kept request), or " +
            $"carry {requestFile} to the host and run '{hostTswap} slot approve request.json approve.json' there, then " +
            $"'{ctx.Prefix} slot accept approve.json' here." + cleanSentence);

        // --- 3. approve: put the request, approve it on the host's terminal, get the approve file ---
        if (ReadLocal(ctx, requestFile, out var request) is { } requestUnreadable)
            throw ApproveFailed(requestUnreadable);
        if (Batch(ctx, via, [.. plain, "slot", "stage", id, "put", "request"], request) is { } putFailure)
            throw ApproveFailed(putFailure);
        if (Interactive(ctx, via, [.. elevated, "slot", "approve", "--staged", id, "--expect", Sha256Hex(request)]) is { } approveFailure)
            throw ApproveFailed(approveFailure);
        if (Remote(ctx, via, [.. plain, "slot", "stage", id, "get", "approve"], ReadOnlyMemory<byte>.Empty, out var got) is { } getTransport)
            throw ApproveFailed(getTransport);
        string approveText;
        try
        {
            var getFailure = got!.ExitCode != 0 ? $"exit code {got.ExitCode}"
                : got.Stdout.Length == 0 ? "no output"
                : ParsesAsApprove(got.Stdout) ? null
                : "its output is not an approve file";
            if (getFailure is not null)
                throw ApproveFailed(getFailure);
            // A3: the line, the local file and what accept parses all come from these very bytes.
            approveText = Encoding.UTF8.GetString(got.Stdout);
            c.Out.WriteLine(
                $"Approve file received: {ApproveFileFingerprint(got.Stdout)}. It must match the approve file fingerprint the host printed " +
                $"above; if it doesn't, press Ctrl-C now (the host's staging folder is then left; remove it with '{clean}').");

            // Brief T34 (#337.5): only an empty line is the Enter; what is typed is not shown (a PIN typed one prompt late, say).
            // Ctrl-C is the end of input here: nothing was written yet, and the message says what is left.
            while (true)
            {
                c.Out.Write("Press Enter to accept it here. ");
                string? typed;
                try
                {
                    typed = c.ReadLineWithoutEcho();
                }
                catch (OperationCanceledException)
                {
                    typed = null;
                }
                if (typed is null)
                    throw new TswapException(
                        $"The approve file's fingerprint wasn't confirmed, so it was not accepted. This machine's pending request is kept; nothing " +
                        $"was added on {via}. Run the same '{ctx.Prefix} slot enrol' again to have it approved again (it continues from the kept " +
                        $"request); the host's staging folder is left: remove it with '{clean}' there.");
                c.Out.WriteLine();
                if (typed.Length == 0)
                    break;
                c.Out.WriteLine(EnterGateRetryText);
            }

            // Brief T56 (#361): the approve file is written only after the Enter, so a process ended before it (SIGINT before
            // the key read starts, Windows' CTRL_C_EVENT, SIGHUP, SIGKILL, a power cut) leaves none behind. Accept parses
            // approveText; the file is for a by-hand 'slot accept' after a failed accept.
            if (WriteLocal(ctx, approveFile, got.Stdout) is { } notSaved)
                throw new TswapException(ApproveNotSavedText(notSaved, via, ctx.Prefix) + cleanSentence);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(got!.Stdout);
        }

        // --- 4. accept, here, from the received bytes ---
        if (AcceptStep(run, fileStore, vaultDir, approveFile, receiptFile, approveText, cleanSentence, interactive: true) is false)
        {
            CleanStaged(ctx, via, plain, id, clean);
            return Enrolled(ctx, via, device, publicKey, folder);
        }

        // --- 5. merge: put the receipt, merge it on the host's terminal (never --yes), clean the staging folder ---
        TswapException MergeFailed(string reason) => new(
            $"This machine has its copy of the vault, but {via} didn't add the slot ({reason}){versionNote}, so the host's own keyring " +
            $"doesn't know it yet. Carry {receiptFile} to the host and run '{hostTswap} slot merge receipt.json' there. Running " +
            "'slot enrol' again would start a new enrolment; the kept receipt is the way to finish this one." + cleanSentence);
        if (ReadLocal(ctx, receiptFile, out var receipt) is { } receiptUnreadable)
            throw MergeFailed(receiptUnreadable);
        if (Batch(ctx, via, [.. plain, "slot", "stage", id, "put", "receipt"], receipt) is { } putReceiptFailure)
            throw MergeFailed(putReceiptFailure);
        if (Interactive(ctx, via, [.. elevated, "slot", "merge", "--staged", id, "--expect", Sha256Hex(receipt)]) is { } mergeFailure)
            throw MergeFailed(mergeFailure);
        CleanStaged(ctx, via, plain, id, clean);

        return Enrolled(ctx, via, device, publicKey, folder);
    }

    /// <summary>Step 1's reason for refusing (null: the host ran tswap); <paramref name="version"/> is its first output line.</summary>
    private static string? PreflightFailure(CommandContext ctx, string via, string[] versionArgs, out string? version)
    {
        version = null;
        var failure = Remote(ctx, via, versionArgs, ReadOnlyMemory<byte>.Empty, out var result) switch
        {
            { } transport => $"could not run: {transport}",
            _ when result!.ExitCode != 0 => $"exited {result.ExitCode}",
            _ when result!.Stdout.Length == 0 => "printed nothing",
            _ => null,
        };
        if (failure is null)
            version = Encoding.UTF8.GetString(result!.Stdout).Split('\n')[0].TrimEnd('\r');
        return failure;
    }

    /// <summary>
    /// A10: when the host's <c>--version</c> differs from this build's, the note every interactive failure carries (the
    /// host's line shown as <see cref="SshRelay"/> shows remote text: control characters replaced, and at most 80 of them).
    /// </summary>
    private static string VersionNote(string? hostVersion)
    {
        if (hostVersion is null || hostVersion == VersionCommand.Line)
            return "";
        var shown = SshRelay.Line("", hostVersion)[3..];
        if (shown.StartsWith("tswap "))
            shown = shown["tswap ".Length..];
        if (shown.Length > 80)
            shown = shown[..80];
        return $" (the host runs tswap {shown}, this machine {VersionCommand.Current}; 'slot stage' needs this version or newer there)";
    }

    /// <summary>
    /// Step 2: <c>slot request</c> here, as by hand (its prompts and output, without the hand-carry steps and with
    /// <paramref name="fingerprintNote"/> under the slot fingerprint: brief T34), into the enrolment folder; or the
    /// kept <paramref name="folder"/> when continuing. Null when the person declined the overwrite question.
    /// </summary>
    private static string? RequestStep(CommandContext ctx, string? folder, string enrolRoot, HardwareBackend? backend, bool? requirePresence,
        bool? passwordFlag, string? vaultDir, bool fresh, string[] fingerprintNote)
    {
        if (folder is not null)
            return folder;
        List<string> requestArgs = [];
        if (backend == HardwareBackend.Tpm)
            requestArgs.Add("--tpm");
        if (backend == HardwareBackend.SecureEnclave)
            requestArgs.AddRange(["--secure-enclave", requirePresence == true ? "--with-touch" : "--no-touch"]);
        if (passwordFlag is { } password)
            requestArgs.Add(password ? "--password" : "--no-password");
        // slot request takes --vault-dir only with --password; accept takes it either way (step 4).
        if (passwordFlag == true && vaultDir is not null)
            requestArgs.AddRange(["--vault-dir", vaultDir]);
        var hooks = new RequestHooks
        {
            PathFor = slotId => Path.Combine(CreateEnrolmentFolder(enrolRoot, slotId), RequestFileName),
            FingerprintNote = fingerprintNote,
        };
        try
        {
            ExecuteRequest(ctx, [.. requestArgs], hooks);
        }
        catch (Exception ex) when (hooks.Saved && !hooks.Written)
        {
            throw new TswapException(
                $"The pending request was saved but its request file was not written ({OneLine(ex.Message)})" +
                (hooks.BackupPath is null ? "" : $"; the previous config was backed up to {hooks.BackupPath}") +
                $". Run '{ctx.Prefix} slot enrol ... --fresh' to start over, or '{ctx.Prefix} slot request <file>' by hand.");
        }
        if (hooks.Declined)
        {
            ctx.Console.Error.WriteLine("Nothing was changed.");
            return null;
        }
        folder = Path.GetDirectoryName(hooks.RequestPath)!;
        // --fresh: only now that the new request file is written, the other enrolments' folders go.
        if (fresh)
            foreach (var other in Directory.GetDirectories(enrolRoot).Where(d => Path.GetFullPath(d) != Path.GetFullPath(folder)))
                if (TryDeleteEnrolmentFolder(ctx, other) is { } reason)
                    ctx.Console.Error.WriteLine($"Note: couldn't delete the earlier enrolment folder {other} ({reason}); delete it by hand.");
        return folder;
    }

    /// <summary>The pending request's device and public key, and the enrolment folder's three file paths.</summary>
    private static (string Device, byte[] PublicKey, string Request, string Approve, string Receipt) Paths(CommandContext ctx, string folder)
    {
        var pending = ctx.Storage.LoadConfig();
        return (PendingDevice(pending), DecodePending(pending.PendingSlotPublicKey!, "public key"),
            Path.Combine(folder, RequestFileName), Path.Combine(folder, ApproveFileName), Path.Combine(folder, ReceiptFileName));
    }

    /// <summary>
    /// Step 4: <c>slot accept</c> here, as by hand (its closing line says enrol has the host merge: brief T34); its receipt into the enrolment folder. True: go on to the merge;
    /// false: joined a shared folder whose receipt wasn't written (nothing more is needed). Every other failure throws,
    /// with <paramref name="cleanNote"/> (interactive mode: the staging folder is left) after T27's lines.
    /// </summary>
    /// <param name="interactive">Brief T34: the interactive mode's hint names the file form of merge (the receipt carried by
    /// hand); batch's names the <c>-</c> form, as its own flow runs it.</param>
    private static bool AcceptStep(EnrolRun run, IFileVaultStore fileStore, string? vaultDir, string approveFile, string receiptFile,
        string? approveText, string? cleanNote, bool interactive)
    {
        var (ctx, via, _, hostTswap, _) = run;
        List<string> acceptArgs = [approveFile, "--receipt", receiptFile];
        if (vaultDir is not null)
            acceptArgs.AddRange(["--vault-dir", vaultDir]);
        try
        {
            ExecuteAccept(ctx, [.. acceptArgs], approveText, fromEnrol: true);
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var exitCode = (ex as TswapException)?.ExitCode ?? 1;
            if (ReadConfigFile(fileStore)?.PendingSlotId is not null)
            {
                // Brief T34: double quotes, which sh, cmd and PowerShell all take (a folder may have spaces).
                // Review round 1 (M4): no trailing separator, which would escape the closing quote in sh and cmd.
                var folderArg = vaultDir is null ? "" : $" --vault-dir \"{Path.TrimEndingDirectorySeparator(Path.GetFullPath(vaultDir))}\"";
                var merge = interactive
                    ? $"carry the receipt to {via} and run '{hostTswap} slot merge receipt.json' there."
                    : $"'{hostTswap} slot merge - < receipt.json' on {via}.";
                throw new TswapException(
                    $"{ex.Message}\nThe host approved this slot but its keyring is unchanged. After fixing that, run '{ctx.Prefix} slot accept " +
                    $"{approveFile}{folderArg}' here, then {merge}" + cleanNote, exitCode);
            }
            // Accept saves the config before it writes the receipt: only a failed receipt write lands here (split as accept splits).
            if (vaultDir is null)
                throw new TswapException(
                    $"{ex.Message}\nThis machine has joined the vault but no receipt was written, so {via} doesn't know the slot. Run " +
                    $"'{ctx.Prefix} slot enrol ... --fresh' for a new enrolment (the simplest way), or have the host merge this machine's " +
                    $"vault folder with '{hostTswap} vault merge <folder>' (that needs sudo beyond the three-command rule)." + cleanNote, exitCode);
            ctx.Console.Error.WriteLine($"Note: slot accept: {ex.Message}");
            ctx.Console.Out.WriteLine($"This machine has joined the shared vault folder {Path.GetFullPath(vaultDir)}; its keyring already has the new " +
                                      "slot, so nothing more is needed (a receipt is only for a machine with its own copy).");
            return false;
        }
    }

    /// <summary>A10: <c>slot stage &lt;id&gt; clean</c> after the enrolment; its failure is a note, never the run's failure.</summary>
    private static void CleanStaged(CommandContext ctx, string via, string[] plain, string id, string clean)
    {
        if (Batch(ctx, via, [.. plain, "slot", "stage", id, "clean"], ReadOnlyMemory<byte>.Empty) is not null)
            ctx.Console.Error.WriteLine($"Note: couldn't remove the host's staging folder; run '{clean}' there.");
    }

    /// <summary>One batch-form call whose stdout is not used; a one-line reason when it failed (null: exit 0).</summary>
    private static string? Batch(CommandContext ctx, string via, string[] remoteArgs, ReadOnlyMemory<byte> stdin)
    {
        if (Remote(ctx, via, remoteArgs, stdin, out var result) is { } transport)
            return transport;
        CryptographicOperations.ZeroMemory(result!.Stdout);
        return result.ExitCode == 0 ? null : $"exit code {result.ExitCode}";
    }

    /// <summary>
    /// One interactive step on the host's own terminal, framed by local lines so the person can tell whose prompt they are
    /// answering; a one-line reason when it failed (null: exit 0).
    /// </summary>
    private static string? Interactive(CommandContext ctx, string via, string[] remoteArgs)
    {
        var c = ctx.Console;
        c.Out.WriteLine($"On {via}: {string.Join(' ', remoteArgs)} (it may ask for your sudo password or the vault's unlock there).");
        c.Out.Flush();
        int exit;
        try
        {
            exit = ctx.Ssh.RunInteractive(via, remoteArgs);
        }
        catch (SshTransportException ex)
        {
            return OneLine(ex.Message);
        }
        finally
        {
            c.Out.WriteLine("Back on this machine.");
        }
        return exit == 0 ? null : $"exit code {exit}";
    }

    private static bool ParsesAsApprove(byte[] bytes)
    {
        try
        {
            SlotEnrolmentFileCodec.DeserializeApprove(Encoding.UTF8.GetString(bytes));
            return true;
        }
        catch (TswapException)
        {
            return false;
        }
    }

    private static string Sha256Hex(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    /// <summary>Step 6: the slot's fingerprint again (the host's view of it was relayed at step 3), the result, and the folder deleted.</summary>
    private static int Enrolled(CommandContext ctx, string via, string device, byte[] publicKey, string folder)
    {
        var c = ctx.Console;
        c.Out.WriteLine($"\nThis machine's slot: {SlotFingerprint.Compute(publicKey)}");
        c.Out.WriteLine($"✓ Enrolled: {via}'s vault now opens with {device}, and this machine has its copy.");
        if (TryDeleteEnrolmentFolder(ctx, folder) is { } reason)
            c.Error.WriteLine($"Note: the enrolment folder is kept: {folder} ({reason}). Delete it by hand.");
        return 0;
    }

    /// <summary>Brief T34: deletes an enrolment folder; null when it went, otherwise the one-line reason it didn't.</summary>
    private static string? TryDeleteEnrolmentFolder(CommandContext ctx, string folder) =>
        TryDeleteLocal(ctx, folder, () => Directory.Delete(folder, recursive: true));

    /// <summary>
    /// Brief T34: one local delete (<paramref name="delete"/> of <paramref name="path"/>, after the seam); null when it went,
    /// otherwise the one-line reason it didn't (only <see cref="IOException"/> and <see cref="UnauthorizedAccessException"/>).
    /// </summary>
    private static string? TryDeleteLocal(CommandContext ctx, string path, Action delete)
    {
        try
        {
            ctx.EnrolSeams?.BeforeLocalAccess?.Invoke(path);
            delete();
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return OneLine(ex.Message);
        }
    }

    /// <summary>Brief T34: reads a local enrolment file; null when it was read, otherwise <c>couldn't read {path}: {reason}</c>.</summary>
    private static string? ReadLocal(CommandContext ctx, string path, out byte[] bytes)
    {
        try
        {
            ctx.EnrolSeams?.BeforeLocalAccess?.Invoke(path);
            bytes = File.ReadAllBytes(path);
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            bytes = [];
            return $"couldn't read {path}: {OneLine(ex.Message)}";
        }
    }

    /// <summary>Brief T34: writes a local enrolment file; null when it was written, otherwise <c>couldn't write {path}: {reason}</c>.</summary>
    private static string? WriteLocal(CommandContext ctx, string path, ReadOnlySpan<byte> bytes)
    {
        try
        {
            ctx.EnrolSeams?.BeforeLocalAccess?.Invoke(path);
            ctx.WriteOutputFile(path, bytes);
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return $"couldn't write {path}: {OneLine(ex.Message)}";
        }
    }

    /// <summary>
    /// Brief T34: the host approved, but this machine couldn't save the approve file. Not the approve failure: the host
    /// did its part, and the retry has the kept request approved again.
    /// </summary>
    internal static string ApproveNotSavedText(string reason, string via, string prefix) =>
        $"The host approved the request, but this machine couldn't save the approve file ({reason}). This machine's pending " +
        $"request is kept; nothing was added on {via}. Fix the cause and run the same '{prefix} slot enrol' again (it continues " +
        "from the kept request and has it approved again).";

    /// <summary>
    /// Step 3's call: the approve file the host printed is written to <paramref name="approveFile"/>; otherwise a reason that
    /// never quotes the output is returned. The captured bytes are zeroed either way. Brief T34: when the host approved but
    /// the local write failed, <paramref name="notSaved"/> is that write's reason and null is returned.
    /// </summary>
    private static string? RunApprove(CommandContext ctx, string via, string[] remoteArgs, byte[] request, string approveFile,
        out string? notSaved)
    {
        notSaved = null;
        if (Remote(ctx, via, remoteArgs, request, out var result) is { } transport)
            return transport;
        try
        {
            if (result!.ExitCode != 0)
                return $"exit code {result.ExitCode}";
            if (result.Stdout.Length == 0)
                return "no output";
            var text = Encoding.UTF8.GetString(result.Stdout);
            try
            {
                SlotEnrolmentFileCodec.DeserializeApprove(text);
            }
            catch (TswapException)
            {
                return "its output is not an approve file";
            }
            var bytes = Encoding.UTF8.GetBytes(text);
            try
            {
                notSaved = WriteLocal(ctx, approveFile, bytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(result!.Stdout);
        }
    }

    /// <summary>One SSH call; a transport failure is returned as a one-line reason (null when the call ran).</summary>
    private static string? Remote(CommandContext ctx, string via, string[] remoteArgs, ReadOnlyMemory<byte> stdin, out SshResult? result)
    {
        try
        {
            result = ctx.Ssh.Run(via, remoteArgs, stdin, ctx.Console.Error);
            return null;
        }
        catch (SshTransportException ex)
        {
            result = null;
            return OneLine(ex.Message);
        }
    }

    private static string OneLine(string text) => text.ReplaceLineEndings(" ").Trim();

    /// <summary>config.json as written, without the store's composition (accept may have switched the store).</summary>
    private static Config? ReadConfigFile(IFileVaultStore store) =>
        store.Owner.FileExists(store.ConfigFile)
            ? System.Text.Json.JsonSerializer.Deserialize(File.ReadAllText(store.ConfigFile), TswapJsonContext.Default.Config)
            : null;

    private static string EnrolmentFolder(string enrolRoot, byte[] slotId) => Path.Combine(enrolRoot, ShortId(slotId));

    /// <summary>The enrolment folder for <paramref name="slotId"/>, made 0700 on Unix (inside the config folder on Windows).</summary>
    private static string CreateEnrolmentFolder(string enrolRoot, byte[] slotId)
    {
        var folder = EnrolmentFolder(enrolRoot, slotId);
        if (OperatingSystem.IsWindows())
            Directory.CreateDirectory(folder);
        else
        {
            const UnixFileMode Private = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            Directory.CreateDirectory(enrolRoot, Private);
            Directory.CreateDirectory(folder, Private);
        }
        return folder;
    }

    /// <summary>
    /// The pending request's device: <c>YubiKey &lt;serial&gt;</c>, this machine's TPM or Secure Enclave; with
    /// <paramref name="qualified"/>, also its touch (Secure Enclave) and whether it needs the vault password.
    /// </summary>
    private static string PendingDevice(Config pending, bool qualified = false)
    {
        var backend = pending.Backend ?? HardwareBackend.YubiKey;
        var device = backend switch
        {
            HardwareBackend.Tpm => "this machine's TPM",
            HardwareBackend.SecureEnclave => "this machine's Secure Enclave",
            _ => pending.PendingSlotHwBlob is { } blob
                ? $"YubiKey {RequestedOtpBlob(DecodePending(blob, "hardware blob")).Serial}"
                : "a YubiKey",
        };
        if (!qualified)
            return device;
        if (backend == HardwareBackend.SecureEnclave)
            device += pending.RequiresTouch == false ? ", no touch" : ", with touch";
        return device + (PendingHasPassword(pending) ? ", with the vault password" : ", without the vault password");
    }

    private static bool PendingHasPassword(Config pending) =>
        pending.PendingVaultPassword is not null
        || ((pending.Backend ?? HardwareBackend.YubiKey) == HardwareBackend.YubiKey && pending.PendingSlotHwBlob is { } blob
            && RequestedOtpBlob(DecodePending(blob, "hardware blob")).RequiresPassword);

    /// <summary>
    /// Whether the backend, touch and password flags this run names agree with the pending request; flags it doesn't name
    /// don't constrain (so the plain retry the failure messages suggest always continues).
    /// </summary>
    private static bool PendingMatches(Config pending, HardwareBackend? backend, bool? requirePresence, bool? password)
    {
        var pendingBackend = pending.Backend ?? HardwareBackend.YubiKey;
        if (backend is { } named && named != pendingBackend)
            return false;
        if (requirePresence is { } presence && pendingBackend == HardwareBackend.SecureEnclave && (pending.RequiresTouch != false) != presence)
            return false;
        return password is not { } wanted || wanted == PendingHasPassword(pending);
    }

    /// <summary>Takes <paramref name="name"/> and its value out of <paramref name="args"/> (null: absent); twice, or no value, is a usage error.</summary>
    private static (string[] Remaining, string? Value) TakeOption(string[] args, string name, string usage)
    {
        var index = Array.IndexOf(args, name);
        if (index < 0)
            return (args, null);
        if (index + 1 >= args.Length || args[index + 1].StartsWith("--") || args.Count(a => a == name) > 1)
            throw new UsageException(usage);
        return ([.. args[..index], .. args[(index + 2)..]], args[index + 1]);
    }

    /// <summary>Takes the flag <paramref name="name"/> out of <paramref name="args"/>; twice is a usage error.</summary>
    private static (string[] Remaining, bool Present) TakeFlag(string[] args, string name, string usage)
    {
        var count = args.Count(a => a == name);
        if (count > 1)
            throw new UsageException(usage);
        return (count == 0 ? args : [.. args.Where(a => a != name)], count == 1);
    }
}
