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
