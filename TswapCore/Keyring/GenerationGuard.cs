namespace TswapCore.Keyring;

/// <summary>
/// The record store's stale-write guard (brief T6 decision 6). It began as issue #118's comparison of a
/// vault generation counter; the record format has carried no such counter since T6 (a write is ordered
/// by its stamp), and the guard compares the record file's bytes instead.
/// </summary>
public static class GenerationGuard
{
    /// <summary>
    /// Brief T6 decision 6, the record store's stale-write guard: throws when a record file's bytes
    /// on disk (<paramref name="onDisk"/>, null when absent) differ in any way from what this command
    /// loaded (<paramref name="loaded"/>, null when it was absent), not only when they carry a newer
    /// stamp. Another tswap process, another machine on a shared folder, or a sync tool wrote it in
    /// between; overwriting would lose that write.
    /// </summary>
    public static void CheckUnchanged(string recordFileName, byte[]? loaded, byte[]? onDisk)
    {
        var same = loaded is null ? onDisk is null : onDisk is not null && loaded.AsSpan().SequenceEqual(onDisk);
        if (same)
            return;
        throw new TswapException(
            $"Refusing to save: record {recordFileName} changed on disk since this command read it (another tswap " +
            "process, another machine sharing the vault folder, or a sync tool wrote it). Nothing was written; run the " +
            "command again to work from the current version.");
    }
}
