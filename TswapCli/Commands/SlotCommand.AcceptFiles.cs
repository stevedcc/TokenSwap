using TswapCore;

namespace TswapCli.Commands;

/// <summary>
/// Brief T74 D8 (#499): once <c>slot accept</c> has joined, the approve file it read and every <c>approve.json</c> kept in
/// <c>&lt;config dir&gt;/enrol/</c> are deleted (each is for a request that can never be finished here any more), as the
/// folder's owner, links deleted as links; <c>slot request</c> deletes the kept ones once its new pending config is saved.
/// A delete that fails is a note, never a failed command.
/// </summary>
public sealed partial class SlotCommand
{
    internal static string ApproveDeletedLine(string fullPath) =>
        $"Approve file deleted: {Validation.TerminalSafeLine(fullPath)} (it isn't needed any more; delete any other copies of it).";

    internal static string KeptApproveDeletedLine(string fullPath) => $"Deleted the kept enrolment file: {Validation.TerminalSafeLine(fullPath)}.";

    internal static string ApproveNotDeletedText(string fullPath, string reason) =>
        $"Note: couldn't delete the approve file {Validation.TerminalSafeLine(fullPath)} ({reason}). Delete it yourself, and any other copies: it holds the " +
        "vault key, wrapped to this machine's slot, and a copy of the vault-password file.";

    internal static string ApproveLinkNote(string fullPath, string target) =>
        $"Note: {Validation.TerminalSafeLine(fullPath)} was a link; only the link was deleted. Delete the file it pointed to yourself: {Validation.TerminalSafeLine(target)}.";

    internal static string KeptApproveFolderNote(string folder, string reason) =>
        $"Note: couldn't look in {folder} for kept approve files ({reason}); delete any approve.json in it yourself.";

    private static bool IsFileError(Exception ex) => ex is IOException or UnauthorizedAccessException or TswapException;

    /// <summary>
    /// D8: deletes <paramref name="approvePath"/> (null: none, as at <c>slot request</c>), then every kept
    /// <c>approve.json</c> directly inside a folder of <c>&lt;config dir&gt;/enrol/</c> (neither <c>enrol/</c> nor a
    /// sub-folder that is a link is followed). Stdout names each file deleted; stderr has a note for each that couldn't be.
    /// </summary>
    private static void DeleteApproveFiles(CommandContext ctx, string? approvePath)
    {
        var fileStore = ctx.Storage as IFileVaultStore;
        var owner = fileStore?.Owner ?? DirectoryOwnerMatcher.Default;
        var read = approvePath is null ? null : Path.GetFullPath(approvePath);
        if (read is not null)
            DeleteApproveFile(ctx, owner, read, ApproveDeletedLine);
        if (fileStore is null)
            return;

        var enrolRoot = Path.GetFullPath(Path.Combine(fileStore.ConfigDir, EnrolFolderName));
        List<string> kept;
        try
        {
            kept = owner.AsOwner(enrolRoot, () =>
            {
                var root = new DirectoryInfo(enrolRoot);
                if (root.LinkTarget is not null)
                    throw new IOException("it is a link, which tswap doesn't follow");
                if (!root.Exists)
                    return File.Exists(enrolRoot) ? throw new IOException("it is not a folder") : [];
                return root.EnumerateDirectories()
                    .Where(d => d.LinkTarget is null)
                    .Select(d => Path.Combine(d.FullName, ApproveFileName))
                    .Where(f => new FileInfo(f) is var info && (info.Exists || info.LinkTarget is not null))
                    .Order(StringComparer.Ordinal)
                    .ToList();
            });
        }
        catch (Exception ex) when (IsFileError(ex))
        {
            ctx.Console.Error.WriteLine(KeptApproveFolderNote(enrolRoot, OneLine(ex.Message)));
            return;
        }
        foreach (var file in kept.Where(f => f != read))
            DeleteApproveFile(ctx, owner, file, KeptApproveDeletedLine);
    }

    /// <summary>
    /// One approve file, as its folder's owner: a link is deleted as a link (never its target), with
    /// <see cref="ApproveLinkNote"/>; nothing is printed when it is already gone.
    /// </summary>
    private static void DeleteApproveFile(CommandContext ctx, DirectoryOwnerMatcher owner, string fullPath, Func<string, string> deletedLine)
    {
        try
        {
            ctx.AcceptSeams?.BeforeApproveDelete?.Invoke(fullPath);
            var (exists, target) = owner.AsOwner(fullPath, () =>
            {
                var info = new FileInfo(fullPath);
                var link = info.LinkTarget is not null;
                return (info.Exists || link, link ? File.ResolveLinkTarget(fullPath, returnFinalTarget: true)?.FullName ?? info.LinkTarget : null);
            });
            if (!exists)
                return;
            owner.Delete(fullPath);
            ctx.Console.Out.WriteLine(deletedLine(fullPath));
            if (target is not null)
                ctx.Console.Error.WriteLine(ApproveLinkNote(fullPath, target));
        }
        catch (Exception ex) when (IsFileError(ex))
        {
            ctx.Console.Error.WriteLine(ApproveNotDeletedText(fullPath, OneLine(ex.Message)));
        }
    }

    /// <summary>
    /// D6 step 1: whether <paramref name="receipt"/> names the approve file <paramref name="approve"/>: the same full path
    /// (ordinal on Linux, ignoring case on Windows and macOS), or a link whose final target is the other's path or the
    /// other's own final target. Best effort: hard links, 8.3 names and Windows trailing dots are not seen, and a
    /// case-sensitive macOS volume may over-refuse; harmless either way, because the approve file is deleted before the
    /// receipt is written, and the receipt write replaces a link instead of writing through it.
    /// </summary>
    private static bool NamesTheSameFile(string approve, string receipt)
    {
        var comparison = OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        var a = Path.GetFullPath(approve);
        var r = Path.GetFullPath(receipt);
        if (string.Equals(a, r, comparison))
            return true;
        var aTarget = FinalTarget(a);
        var rTarget = FinalTarget(r);
        return (aTarget is not null && (string.Equals(aTarget, r, comparison) || (rTarget is not null && string.Equals(aTarget, rTarget, comparison))))
               || (rTarget is not null && string.Equals(rTarget, a, comparison));
    }

    /// <summary>
    /// #507: refuses a <c>--receipt</c> path that is, or leads through links to, a place in the config folder or a vault
    /// folder (this machine's own, or <paramref name="vaultDir"/>): the receipt would replace config.json, the keyring or a
    /// record. Whole folders, not only existing files: accept itself creates files there before it writes the receipt. The one
    /// place allowed is below <c>&lt;config dir&gt;/enrol/</c>, where <c>slot enrol</c> keeps its files; a link at
    /// <c>enrol</c> is followed for the receipt but not for that permission, so it opens no way into either folder. A path
    /// whose links can't be followed is refused. Not seen, as in <see cref="NamesTheSameFile"/>: 8.3 names. Hard links
    /// needn't be: the write replaces the name.
    /// </summary>
    private static void RequireReceiptOutsideTheVault(CommandContext ctx, string receipt, string? vaultDir)
    {
        if (ctx.Storage is not IFileVaultStore store)
            return;
        var given = Path.GetFullPath(receipt);
        var real = ThroughLinks(given) ?? throw LinksNotFollowed(given);
        var enrol = Path.GetFullPath(Path.Combine(store.ConfigDir, "enrol"));
        var realEnrol = Path.Combine(ThroughLinks(store.ConfigDir) ?? throw LinksNotFollowed(store.ConfigDir), "enrol");
        string?[] folders = [store.ConfigDir, vaultDir, (ctx.Storage as RecordVaultStore)?.VaultDir];
        foreach (var folder in folders)
        {
            if (folder is null)
                continue;
            var realFolder = ThroughLinks(folder) ?? throw LinksNotFollowed(folder);
            if (Refused(given, folder, enrol) || Refused(real, realFolder, realEnrol))
                throw new TswapException(
                    $"The receipt can't be written to {given}: that is in {Path.GetFullPath(folder)}, which holds this machine's tswap config " +
                    "or vault. Nothing was changed. Give another place with --receipt <file>.");
        }

        // In the folder, and not below an enrol folder that is itself below the folder.
        static bool Refused(string path, string folder, string enrol) =>
            RecoveryKeyFile.IsInside(path, folder) && !(Below(path, enrol) && Below(enrol, folder));

        static bool Below(string path, string folder) => RecoveryKeyFile.IsInside(path, folder) && !RecoveryKeyFile.IsInside(folder, path);

        static TswapException LinksNotFollowed(string path) =>
            new($"tswap can't follow the links in {Validation.TerminalSafeLine(path)}, so it can't tell where the receipt would go. Nothing was changed. " +
                "Give another place with --receipt <file>.");
    }

    /// <summary>
    /// <paramref name="path"/> with every link in it followed, its missing parts kept as they are (a link to a missing file
    /// gives that file); null when a link can't be followed (a loop, or no access).
    /// </summary>
    private static string? ThroughLinks(string path)
    {
        var links = 0;
        return Follow(Path.GetFullPath(path));

        string? Follow(string full)
        {
            var root = Path.GetPathRoot(full)!;
            var real = root;
            foreach (var part in full[root.Length..].Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries))
            {
                real = Path.Combine(real, part);
                try
                {
                    if (new FileInfo(real).LinkTarget is null)
                        continue;
                    if (++links > 64 || File.ResolveLinkTarget(real, returnFinalTarget: true) is not { } target || Follow(target.FullName) is not { } followed)
                        return null;
                    real = followed;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return null;
                }
            }
            return real;
        }
    }

    /// <summary>A link's final target; null for no link, or one that can't be followed.</summary>
    private static string? FinalTarget(string path)
    {
        try
        {
            return new FileInfo(path).LinkTarget is null ? null : File.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
