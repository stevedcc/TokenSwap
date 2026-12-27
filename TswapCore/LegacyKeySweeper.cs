namespace TswapCore;

/// <summary>Brief T74 D5: what <see cref="IFileVaultStore.SweepLegacyPendingKeys"/> changed, and its notes (stderr).</summary>
public sealed record LegacyKeySweepResult(IReadOnlyList<string> Changed, IReadOnlyList<string> Notes);

/// <summary>Brief T74 D5 test seams: each is called with a file's full path, around the sweep's read and before its write.</summary>
public sealed class LegacyKeySweepSeams
{
    public Action<string>? BeforeRead { get; init; }
    public Action<string>? AfterRead { get; init; }
    public Action<string>? BeforeWrite { get; init; }
}

/// <summary>
/// Brief T74 D5: the sweep both file stores run (<see cref="IFileVaultStore.SweepLegacyPendingKeys"/>): it removes a
/// 0.3.3 plain pending key (<see cref="LegacyPendingKey"/>) from the live <c>config.json</c> and from every file beside it
/// whose name starts with <c>config</c>, as the folder's owner, rewriting each 0600. The live file refuses (a
/// <see cref="TswapException"/> with one of the texts here) when it can't be cleaned or checked; an old copy only gets a
/// note, so an old backup can't block the command that would clean the live file. It never backs a file up before
/// stripping it (a backup would copy the key it removes). On Windows the replace itself makes one for a moment (#524); if it
/// can't be deleted it is named in a warning, and, its name starting with <c>config</c>, the next sweep strips it too. The texts are D7's; the CLI shows them through
/// <c>TswapCli.LegacyKeySweep</c>.
/// </summary>
public static class LegacyKeySweeper
{
    private const string Legacy = "an unprotected slot private key left by tswap 0.3.3 or older";
    private const long MaxCopySize = 1024 * 1024;

    public static string LegacyPendingNotRemovedText(string configFile, string reason) =>
        $"{configFile} holds {Legacy}, and tswap couldn't remove it ({reason}). Nothing else was done. Fix the cause and run the " +
        "command again; until then, keep that file private and delete every approve file made for this machine.";

    public static string LegacyKeyLinkedConfigText(string configFile, string target) =>
        $"{configFile} is a link to {target}, and the file it points to holds {Legacy}. Nothing was changed. Remove the " +
        $"{LegacyPendingKey.MemberName} line from {target} (or replace the link with the file itself), then run the command again.";

    public static string LegacyKeyChangedText(string configFile) =>
        $"{configFile} changed while tswap was removing {Legacy}, so it was left as it is and may still hold the key. Nothing " +
        "else was done. Run the command again.";

    public static string LegacyKeyUnreadableText(string configFile, string reason) =>
        $"tswap couldn't read {configFile} to check it for {Legacy} ({reason}). Nothing was changed. Fix the cause and run the " +
        "command again.";

    public static string LegacyCopyNotCleanedNote(string path, string reason) =>
        $"Note: couldn't check {path} for {Legacy} ({reason}); delete it if you don't need it.";

    public static string LegacyKeysRemovedNotice(IEnumerable<string> files) =>
        $"Removed an unprotected slot private key, left by tswap 0.3.3 or older, from: {string.Join(", ", files)}. This is done " +
        "first, whatever the command does next; a later \"Nothing was changed\" is about the rest. Copies whose names don't start " +
        "with \"config\", copies in other folders, and hard links to config.json are not cleaned: delete them yourself, and every " +
        "approve file made for this machine before tswap 0.3.4.";

    private const string LinkReason = "it is a link";
    private const string NotRegularReason = "it is not a regular file";
    private const string LargeReason = "it is larger than 1 MiB";
    private const string ChangedReason = "it changed while tswap was checking it";
    private static readonly string UnparseableReason = $"it isn't valid JSON but mentions {LegacyPendingKey.MemberName}";

    /// <summary>The one-line form of an exception's message, as the notes and refusals show it.</summary>
    private static string OneLine(Exception ex) => ex.Message.ReplaceLineEndings(" ").Trim();

    private static bool IsFileError(Exception ex) => ex is IOException or UnauthorizedAccessException or TswapException;

    /// <summary>
    /// Runs the sweep on <paramref name="configDir"/> (whose live config is <paramref name="configFile"/>, excluded from the
    /// copies by its exact name <c>config.json</c>), reading and writing through <paramref name="owner"/>.
    /// </summary>
    public static LegacyKeySweepResult Sweep(string configDir, string configFile, DirectoryOwnerMatcher owner, LegacyKeySweepSeams? seams)
    {
        List<string> changed = [];
        List<string> notes = [];
        var folder = Path.GetFullPath(configDir);
        if (!owner.AsOwner(folder, () => Directory.Exists(folder)))
            return new(changed, notes);

        var live = Path.GetFullPath(configFile);
        // A dangling link holds no key: it is left to the command, which says what it always said (GLM r1 F1).
        if (owner.AsOwner(live, () => LiveExists(live)))
            SweepLive(live, owner, seams, changed);

        var entries = owner.AsOwner(folder, () => new DirectoryInfo(folder).EnumerateFileSystemInfos()
            .Where(e => e.Name.StartsWith("config", StringComparison.OrdinalIgnoreCase) && !string.Equals(e.Name, "config.json", StringComparison.Ordinal))
            .Select(e => (e.FullName, e.LinkTarget, IsDirectory: e is DirectoryInfo, Regular: IsRegularFile(e.FullName), Length: e is FileInfo f ? f.Length : 0))
            .OrderBy(e => e.FullName, StringComparer.Ordinal)
            .ToList());
        foreach (var entry in entries)
        {
            if (entry.LinkTarget is not null)
                notes.Add(LegacyCopyNotCleanedNote(entry.FullName, LinkReason));
            else if (entry.IsDirectory)
                continue; // never entered, and not worth a note
            else if (!entry.Regular)
                notes.Add(LegacyCopyNotCleanedNote(entry.FullName, NotRegularReason));
            else if (entry.Length > MaxCopySize)
                notes.Add(LegacyCopyNotCleanedNote(entry.FullName, LargeReason));
            else
                switch (SweepCopy(entry.FullName, owner, seams))
                {
                    case (true, _):
                        changed.Add(entry.FullName);
                        break;
                    case (false, { } reason):
                        notes.Add(LegacyCopyNotCleanedNote(entry.FullName, reason));
                        break;
                }
        }
        return new(changed, notes);
    }

    /// <summary>Whether the live config is there to read: a regular file, or a link whose final target exists.</summary>
    private static bool LiveExists(string live)
    {
        var info = new FileInfo(live);
        if (info.LinkTarget is null)
            return info.Exists;
        return File.ResolveLinkTarget(live, returnFinalTarget: true) is { Exists: true };
    }

    /// <summary>True for a regular file (never a FIFO, socket or device, whose read could hang).</summary>
    private static bool IsRegularFile(string path)
    {
        if (OperatingSystem.IsWindows())
            return !Directory.Exists(path);
        return Broker.BrokerNative.LStat(path) is { Type: Broker.BrokerNative.EntryType.Regular };
    }

    private static void SweepLive(string live, DirectoryOwnerMatcher owner, LegacyKeySweepSeams? seams, List<string> changed)
    {
        // A linked live config is read through, only to check it: rewriting would replace the link with a stripped file
        // and leave the key in its target (WriteAtomic replaces links). Hard links are not detected: a config.json that is
        // a second name of a file elsewhere is stripped at this name, and the other name keeps the key.
        var linkTarget = new FileInfo(live).LinkTarget;
        var bytes = ReadLive(live, owner, seams);
        var stripped = LegacyPendingKey.Strip(bytes, live);
        if (stripped is null)
            return;
        if (linkTarget is not null)
        {
            var target = File.ResolveLinkTarget(live, returnFinalTarget: true)?.FullName ?? linkTarget;
            throw new TswapException(LegacyKeyLinkedConfigText(live, target));
        }
        var reread = ReadLive(live, owner, seams: null);
        if (!reread.AsSpan().SequenceEqual(bytes))
        {
            // Another process saved it meanwhile: written over by nothing. Still a key: refuse (it may be there).
            if (LegacyPendingKey.Strip(reread, live) is null)
                return;
            throw new TswapException(LegacyKeyChangedText(live));
        }
        try
        {
            seams?.BeforeWrite?.Invoke(live);
            owner.WriteAtomic(live, stripped, keepMode: false);
        }
        catch (Exception ex) when (IsFileError(ex))
        {
            throw new TswapException(LegacyPendingNotRemovedText(live, OneLine(ex)));
        }
        changed.Add(live);
    }

    private static byte[] ReadLive(string live, DirectoryOwnerMatcher owner, LegacyKeySweepSeams? seams)
    {
        byte[] bytes;
        try
        {
            seams?.BeforeRead?.Invoke(live);
            bytes = owner.ReadAllBytes(live);
        }
        catch (Exception ex) when (IsFileError(ex))
        {
            throw new TswapException(LegacyKeyUnreadableText(live, OneLine(ex)));
        }
        seams?.AfterRead?.Invoke(live);
        return bytes;
    }

    /// <summary>One old copy, through the live file's steps: whether it was stripped now, or why it couldn't be checked.</summary>
    private static (bool Stripped, string? Reason) SweepCopy(string path, DirectoryOwnerMatcher owner, LegacyKeySweepSeams? seams)
    {
        try
        {
            seams?.BeforeRead?.Invoke(path);
            var bytes = owner.ReadAllBytes(path);
            seams?.AfterRead?.Invoke(path);
            var stripped = LegacyPendingKey.Strip(bytes, path);
            if (stripped is null)
                return (false, null);
            var reread = owner.ReadAllBytes(path);
            if (!reread.AsSpan().SequenceEqual(bytes))
                return (false, LegacyPendingKey.Strip(reread, path) is null ? null : ChangedReason);
            seams?.BeforeWrite?.Invoke(path);
            owner.WriteAtomic(path, stripped, keepMode: false);
            return (true, null);
        }
        catch (LegacyKeyUncheckableException)
        {
            return (false, UnparseableReason);
        }
        catch (Exception ex) when (IsFileError(ex))
        {
            return (false, OneLine(ex));
        }
    }
}
