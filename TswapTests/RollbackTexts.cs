using TswapCore.Keyring;

namespace TswapTests;

/// <summary>
/// Brief T61 (#197), round 14-15: the one helper that builds the expected texts holding a quoted elevated command, for
/// the OS the test runs on (CI runs the suite on Windows too). Only the elevation words come from production
/// (<see cref="SeenFloor.Sudo"/>, <see cref="ConflictDisplay.Elevated"/>, <c>ElevatedCommand.Quoted</c>); every other word
/// is a literal here. It never calls a production text builder (<c>CapRefusal</c>, <c>OlderWarning</c>, ...).
/// </summary>
internal static class RollbackTexts
{
    public static string Sudo(string command, bool? windows = null) => SeenFloor.Sudo(command, windows ?? OperatingSystem.IsWindows());

    public static string Elevated(string command, bool? windows = null) => ConflictDisplay.Elevated(command, windows ?? OperatingSystem.IsWindows());

    public static string Cli(string command, bool? windows = null) =>
        TswapCli.ElevatedCommand.Quoted("tswap", command, windows ?? OperatingSystem.IsWindows());

    /// <summary>R1's warning tail (everything after the state), literal.</summary>
    public static string OlderTail(string name) =>
        ". A sync restore, a backup you restored, a stale copy or someone with access to the vault folder replaced it. If a sync is in " +
        "progress, wait for it to finish and run again. Changes to it are refused until it is repaired: " +
        $"{Sudo("vault merge <a newer copy>")}, or keep this version with {Sudo($"vault accept-rollback {name}")}.";

    /// <summary>R2's warning.</summary>
    public static string Missing(string file, string seenOn, bool deleted = false) =>
        $"⚠ Record {file}, which this machine saw on {seenOn}, is missing from the vault folder " +
        (deleted ? "(it recorded a delete; without it a stale copy can bring the secret back)" : "(its secret is gone)") +
        ". A sync restore, a backup you restored, a stale copy or someone with access to the vault folder removed it. If a sync is in " +
        "progress, wait for it to finish and run again. Changes to it are refused until it is repaired: " +
        $"{Sudo("vault merge <a newer copy>")}, or accept that it is gone with {Sudo($"vault accept-rollback --file {file}")} (or --all).";

    /// <summary>The <c>Older</c> refusal without its closing <c>Nothing was written.</c>.</summary>
    public static string OlderRefusal(string name) =>
        $"Refused: the record of '{name}' is older than the copy this machine saw (see the warning above), so changing it could undo a " +
        $"change made elsewhere, such as a delete or a burn. Repair it first: {Sudo("vault merge <a newer copy>")}, or " +
        $"{Sudo($"vault accept-rollback {name}")} to keep this version.";

    /// <summary>The <c>Missing</c> refusal without its closing sentence.</summary>
    public static string MissingRefusal(string name) =>
        $"Refused: the record of '{name}' is missing from the vault folder, though this machine saw it (see the warning above), so writing " +
        $"it could undo a change made elsewhere, such as a delete or a burn. Repair it first: {Sudo("vault merge <a newer copy>")}, or " +
        $"{Sudo($"vault accept-rollback {name}")} to accept that it is gone.";

    public static string DeleteLine(string name, bool? windows = null) => windows ?? OperatingSystem.IsWindows()
        ? $" To delete it anyway, accept its current state first: 'tswap vault accept-rollback {name}', then 'tswap delete {name}' (from an elevated command prompt)."
        : $" To delete it anyway, accept its current state first: 'sudo tswap vault accept-rollback {name} && sudo tswap delete {name}'.";

    public static string GoneLine(string name) =>
        $" It is already gone from the vault folder: accept that with {Sudo($"vault accept-rollback {name}")}; there is nothing to delete.";

    public static string OrderSentence(string name) =>
        $"Because it also holds as many set-aside values as a record can store, repair it in this order: {Sudo($"vault accept-rollback {name}")}, " +
        $"then {Sudo($"conflicts --clear {name}")}, then {Sudo("vault merge <a newer copy>")} if one exists.";

    /// <summary>T60's <c>MergeCapRefusal</c>, plain or with the rollback variant (the pinned literal, round 13).</summary>
    public static string MergeCap(string name, bool rolledBack) =>
        $"Refused: after this merge '{name}' would hold more values a merge set aside than a record can store (64, or 256 KiB). Drop some " +
        $"first with {Elevated($"conflicts --clear {name}")}{(rolledBack ? " (on a rolled-back record, accept it first)" : "")} on the machine " +
        $"whose folder holds them (this one, or the one the other folder came from), or remove the stale conflicted copies of '{name}' that " +
        "hold them (the only way when no machine holds them: a backup, or values only this merge would set aside), then merge again. " +
        (rolledBack ? OrderSentence(name) + " " : "") + "Nothing was written.";

    /// <summary>T60's <c>CapRefusal</c>, plain or with the rollback variant (the pinned literal, round 13).</summary>
    public static string Cap(string name, bool rolledBack) =>
        $"Refused: '{name}' holds more values a merge set aside than a record can store (64, or 256 KiB). Drop some first with " +
        $"{Elevated($"conflicts --clear {name}")}{(rolledBack ? " (on a rolled-back record, accept it first)" : "")}. " +
        (rolledBack ? OrderSentence(name) + " " : "") + "Nothing was written.";
}
