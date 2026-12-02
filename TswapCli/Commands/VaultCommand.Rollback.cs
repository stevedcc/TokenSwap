using System.Runtime.InteropServices;
using TswapCore;
using TswapCore.Keyring;

namespace TswapCli.Commands;

/// <summary>
/// Brief T61 (#197): <c>sudo tswap vault restore-slots [--yes]</c> (Task 3) puts back keyring slots this machine saw that
/// the vault folder's keyring lost, from this machine's <c>seen-keyring</c>; no unlock and no <c>LoadConfig</c>.
/// </summary>
public sealed partial class VaultCommand
{
    private static string RestoreSlotsUsage(CommandContext ctx) => $"sudo {ctx.Prefix} vault restore-slots [--yes]";

    private static string AcceptRollbackUsage(CommandContext ctx) =>
        $"sudo {ctx.Prefix} vault accept-rollback <name>… [--file <64 hex>]… | sudo {ctx.Prefix} vault accept-rollback --all";

    private int RestoreSlots(CommandContext ctx, string[] args)
    {
        if (args is not (["restore-slots"] or ["restore-slots", "--yes"]))
            throw new UsageException(RestoreSlotsUsage(ctx));
        var yes = args.Length == 2;
        if (ctx.Storage is not RecordVaultStore store)
            throw new TswapException(
                $"'vault restore-slots' works on record-store vaults only. Convert this vault first: sudo {ctx.Prefix} migrate --to-records");
        ctx.RequireSudo("vault restore-slots");
        var c = ctx.Console;
        var windows = ctx.Os == OSPlatform.Windows;

        var machine = store.LoadMachineConfig();
        Keyring? folder;
        string? folderProblem = null;
        try
        {
            folder = store.ReadFolderKeyring();
        }
        catch (TswapException ex)
        {
            folder = null;
            folderProblem = $"The keyring file {store.KeyringFile} can't be read: {ex.Message}.";
        }
        if (folder is null)
        {
            var text = folderProblem ?? $"The vault folder {store.VaultDir} has no keyring file. If it is synced, wait for the sync to finish; " +
                "otherwise restore the folder from a backup.";
            var offered = machine.VaultIdBytes is { } id
                ? store.SeenKeyringFiles().Where(f => Path.GetFileName(f) == $"seen-keyring-{SeenPrefix(id)}").ToList()
                : store.SeenKeyringFiles().ToList();
            foreach (var file in offered)
                text += $"\nThis machine kept a copy of every slot it saw: {file}. It is a complete keyring; to put it back, copy it to {store.KeyringFile}.";
            throw new TswapException(text);
        }

        var (state, seen) = store.ReadSeenKeyring(folder.VaultId);
        var seenPath = Path.Combine(store.ConfigDir, $"seen-keyring-{SeenPrefix(folder.VaultId)}");
        switch (state)
        {
            case SeenFileState.Missing or SeenFileState.Damaged:
                throw new TswapException($"This machine has no record of slots for vault {SeenPrefix(folder.VaultId)}; nothing to put back.");
            case SeenFileState.Unreadable:
                throw new TswapException($"This machine's copy of the slots ({seenPath}) can't be read now; nothing was put back. Run this again when it can be read.");
            case SeenFileState.Newer:
                throw new TswapException("Nothing was put back.");
        }
        if (!RecordVaultStore.SameKeyringHeader(seen!, folder))
        {
            c.Error.WriteLine(RecordVaultStore.KeyringDiffersWarning(store.KeyringFile, seenPath));
            throw new TswapException("Nothing was put back.");
        }

        var ownId = machine.KeyringSlotId is { } own ? Convert.FromBase64String(own) : null;
        List<Slot> missing = [];
        foreach (var slot in seen!.Slots)
        {
            var present = folder.Slots.FirstOrDefault(s => s.SlotId.AsSpan().SequenceEqual(slot.SlotId));
            if (present is null)
                missing.Add(slot);
            else if (!KeyringUnion.SameSlot(present, slot))
            {
                c.Error.WriteLine(RecordVaultStore.SlotDiffersWarning(present, store.KeyringFile, seenPath));
                if (ownId is not null && slot.SlotId.AsSpan().SequenceEqual(ownId))
                    c.Error.WriteLine(OwnSlotDiffers(ctx.Prefix, windows, Convert.ToHexStringLower(slot.SlotId)[..8], store.VaultDir, seenPath));
            }
        }
        if (missing.Count == 0)
        {
            c.Out.WriteLine("Nothing to put back.");
            return 0;
        }
        var described = missing.Select(Describe).ToList();
        if (!yes && c.IsInputRedirected)
            throw new TswapException(
                $"The keyring this machine saw has {missing.Count} slot(s) the vault folder's keyring lacks:\n" +
                string.Join("\n", described.Select(d => "  " + d)) +
                "\nPutting a slot back gives whoever holds its device a way to open this vault again. Compare each fingerprint with the one " +
                "shown when that slot was created, then run this again on a terminal to confirm each one, or pass --yes. Nothing was put back.");
        foreach (var line in described)
        {
            c.Out.WriteLine($"Putting back: {line}");
            if (!yes && !YesNo.Ask(c.Out.Write, c.ReadLine, "Put it back? Compare the fingerprint first.", defaultAnswer: null))
                throw new TswapException("Slot not confirmed. Nothing was put back.");
        }
        store.RestoreSlots(folder, missing);
        c.Out.WriteLine($"✓ Put back {missing.Count} slot(s) in {store.KeyringFile}.");
        return 0;
    }

    /// <summary>
    /// Brief T61, Task 4: <c>sudo tswap vault accept-rollback NAME… | --file &lt;64 hex&gt;… | --all</c>: keeps a rolled-back record as
    /// it now is, on this machine. Arguments first, then the record-store check, then sudo, then the unlock.
    /// </summary>
    private int AcceptRollback(CommandContext ctx, string[] args)
    {
        var usage = AcceptRollbackUsage(ctx);
        List<string> names = [];
        List<string> files = [];
        var all = false;
        for (var i = 1; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg == "--all")
            {
                if (all)
                    throw new UsageException(usage);
                all = true;
            }
            else if (arg == "--file")
            {
                if (i + 1 >= args.Length)
                    throw new UsageException(usage);
                var file = args[++i];
                if (!System.Text.RegularExpressions.Regex.IsMatch(file, @"^[0-9a-f]{64}\z"))
                    throw new TswapException("--file takes a record's file name: 64 lower-case hex digits, as the warning prints it.");
                files.Add(file);
            }
            else if (arg.StartsWith("--", StringComparison.Ordinal))
                throw new UsageException(usage);
            else
            {
                Validation.ValidateName(arg);
                names.Add(arg);
            }
        }
        if ((!all && names.Count == 0 && files.Count == 0) || (all && (names.Count > 0 || files.Count > 0)))
            throw new UsageException(usage);
        if (ctx.Storage is not RecordVaultStore store)
            throw new TswapException(
                $"'vault accept-rollback' works on record-store vaults only. Convert this vault first: sudo {ctx.Prefix} migrate --to-records");
        ctx.RequireSudo("vault accept-rollback");
        var windows = ctx.Os == OSPlatform.Windows;
        var config = store.LoadConfig();
        var key = ctx.Unlock(config);
        try
        {
            var results = store.AcceptRollback(key, names, files, all);
            var c = ctx.Console;
            var any = false;
            foreach (var result in results)
            {
                var shown = result.Name is { } n ? Validation.Printable(n) : null;
                var check = result.Check;
                if (result.Unreadable)
                {
                    c.Out.WriteLine(shown is not null
                        ? $"Nothing to accept for '{shown}': its record can't be read (see the warning above)."
                        : $"Nothing to accept for record {result.FileName}: its record can't be read (see the warning above).");
                    continue;
                }
                if (!check.Flagged)
                {
                    if (!all)
                        c.Out.WriteLine(shown is not null && names.Contains(result.Name!)
                            ? $"Nothing to accept for '{shown}': it isn't older than this machine saw."
                            : $"Nothing to accept for record {result.FileName}: it isn't older than this machine saw.");
                    continue;
                }
                any = true;
                if (check.Rollback == Rollback.Missing)
                    c.Out.WriteLine(shown is not null
                        ? $"✓ Accepted that '{shown}' is gone (record {result.FileName}; this machine saw it on {SeenFloor.Time(result.Floor!.Write)})."
                        : $"✓ Accepted that record {result.FileName} is gone (this machine saw it on {SeenFloor.Time(result.Floor!.Write)}).");
                else if (check.Rollback == Rollback.Older)
                    c.Out.WriteLine($"✓ Accepted the current version of '{shown}' ({Why(result.Floor!, result.Current!)}).");
                if (check.EntriesGone.Count > 0)
                    c.Out.WriteLine($"✓ Accepted that '{shown}' no longer holds {check.EntriesGone.Count} value(s) a merge had set aside.");
                if (check.BurnsGone.Count > 0)
                    c.Out.WriteLine($"✓ Accepted that {check.BurnsGone.Count} value(s) of '{shown}' a merge had set aside are no longer marked burned.");
                if (check.RetiredBack.Count > 0)
                    c.Out.WriteLine($"✓ Accepted that '{shown}' holds {check.RetiredBack.Count} value(s) again that were dropped on purpose; drop them " +
                        $"with {ElevatedCommand.Quoted(ctx.Prefix, $"conflicts --clear {shown}", windows)} if that is still wanted.");
            }
            if (all && !any)
                c.Out.WriteLine("Nothing to accept: no record is older than this machine saw.");
            return 0;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>R1's accepted line's <c>&lt;why&gt;</c>, by Task 2's <c>&lt;state&gt;</c> row (MiMo r4 M-4).</summary>
    private static string Why(RecordFloor floor, SeenRecord current)
    {
        var older = current.Version.CompareTo(floor.Version) < 0;
        if (older && floor.Deleted && !current.Deleted)
            return "it was deleted when this machine last saw it";
        if (older)
            return $"this machine last saw a newer version, from machine {SeenFloor.Machine(floor.Version)} at {SeenFloor.Time(floor.Version)}";
        if (current.Version.Equals(floor.Version) && floor.Burn is not null && current.Burn is null)
            return "it was burned when this machine last saw it";
        return $"this machine last saw a later change, made at {SeenFloor.Time(floor.Write)} by machine {SeenFloor.Machine(floor.Write)}";
    }

    private static string SeenPrefix(byte[] vaultId) => Convert.ToHexStringLower(vaultId)[..16];

    /// <summary>Claude M-10: a slot <see cref="SlotCommand.DescribeSlot"/> can't describe is still shown, by id and fingerprint.</summary>
    private static string Describe(Slot slot)
    {
        try
        {
            return SlotCommand.DescribeSlot(slot);
        }
        catch (TswapException ex)
        {
            return $"slot {Convert.ToHexStringLower(slot.SlotId)[..8]} (a slot this tswap can't describe: {ex.Message}), fingerprint " +
                SlotFingerprint.Compute(slot.PublicKey);
        }
    }

    /// <summary>The own-slot "differs" instruction, built here from ctx (GLM r15 Minor 3), as the unlock words it.</summary>
    private static string OwnSlotDiffers(string prefix, bool windows, string id8, string vaultDir, string seenPath) =>
        $"This machine's slot {id8} in the keyring in {vaultDir} differs from the one this machine saw: the keyring was damaged or tampered " +
        $"with. config.json is fine. Move {Path.Combine(vaultDir, "keyring")} aside, copy {seenPath} in its place, and compare the two. " +
        $"Then run {ElevatedCommand.Quoted(prefix, "vault restore-slots", windows)} on each other machine, so slots added since this machine " +
        "last read the keyring come back too.";
}
