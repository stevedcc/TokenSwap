using TswapCore;

namespace TswapCli;

/// <summary>
/// Brief T74 D5: the legacy-key sweep as the commands run it (<c>slot request</c>, <c>approve</c>, <c>accept</c>,
/// <c>merge</c>, <c>add</c>, <c>enrol</c>, <c>slots</c> and <c>init</c>): the store's
/// <see cref="IFileVaultStore.SweepLegacyPendingKeys"/> on the config folder in use, then
/// <see cref="LegacyKeysRemovedNotice"/> for what it changed and each note, on stderr. The texts are D7's (defined in
/// <see cref="LegacyKeySweeper"/>, which the store throws them from).
/// </summary>
internal static class LegacyKeySweep
{
    internal static string LegacyPendingNotRemovedText(string configFile, string reason) => LegacyKeySweeper.LegacyPendingNotRemovedText(configFile, reason);
    internal static string LegacyKeyLinkedConfigText(string configFile, string target) => LegacyKeySweeper.LegacyKeyLinkedConfigText(configFile, target);
    internal static string LegacyKeyChangedText(string configFile) => LegacyKeySweeper.LegacyKeyChangedText(configFile);
    internal static string LegacyKeyUnreadableText(string configFile, string reason) => LegacyKeySweeper.LegacyKeyUnreadableText(configFile, reason);
    internal static string LegacyCopyNotCleanedNote(string path, string reason) => LegacyKeySweeper.LegacyCopyNotCleanedNote(path, reason);
    internal static string LegacyKeysRemovedNotice(IEnumerable<string> files) => LegacyKeySweeper.LegacyKeysRemovedNotice(files);

    /// <summary>Sweeps the config folder of <paramref name="ctx"/>'s store (nothing for a store that isn't file-based).</summary>
    public static void Run(CommandContext ctx)
    {
        if (ctx.Storage is not IFileVaultStore store)
            return;
        var result = store.SweepLegacyPendingKeys(ctx.AcceptSeams?.Sweep);
        if (result.Changed.Count > 0)
            ctx.Console.Error.WriteLine(LegacyKeysRemovedNotice(result.Changed));
        foreach (var note in result.Notes)
            ctx.Console.Error.WriteLine(note);
    }
}
