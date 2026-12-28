using TswapCore;

namespace TswapCli.Commands;

/// <summary>
/// Fix round 1, B (owner decision 2026-10-30): <c>sudo tswap restore &lt;name&gt;</c> writes the
/// value the last rotation replaced back as a new version (the rotated-away value becomes the
/// previous one). If the restored value's version had a burn, that burn is outstanding again: it is
/// still compromised. Sudo because it changes the vault (it displays nothing). Record store only.
/// </summary>
public sealed class RestoreCommand : ICliCommand
{
    public string Name => "restore";
    public string HelpUsage => "restore <name> [--discarded [--stamp S]]";
    public string Description => "Put back the value a rotation replaced, as a new version (record store)";
    public bool RequiresSudo => true;

    public int Execute(CommandContext ctx, string[] args)
    {
        // Brief T60 (#312): NAME, NAME --discarded, NAME --discarded --stamp S (--stamp S either side of --discarded);
        // every other form gives the usage line as it was (GLM r9 I-2).
        if (Parse(args) is not var (name, discarded, stamp))
            throw new UsageException($"sudo {ctx.Prefix} restore <name>");
        Validation.ValidateName(name);
        ctx.RequireSudo("restore");
        if (discarded)
            return RestoreDiscarded(ctx, name, stamp);

        var config = ctx.Storage.LoadConfig();
        var key = ctx.Unlock(config);
        // Brief T16-S2b: only this record is read, and only the previous value is decrypted (it is
        // sealed again under the new version's key); the burn line comes from the state written.
        using var writer = ctx.OpenVaultForWrite(key);
        try
        {
            // Brief T60 (#312), Task 4: on the record as opened, before staging.
            ConflictWarnings.ForSecret(ctx, writer.Record(name));
            // Brief T73 (D9): for a valid stored plain-type, the bytes Restore decrypts anyway are checked (no second decryption).
            var plainType = PlainTypeWrites.Stored(writer, name);
            var fits = true;
            if (plainType is not null && SecretLocator.Yaml.YamlTypes.TryParsePlainType(plainType, out _, out _))
                writer.Restore(name, previous => fits = TswapCore.Markers.PlainFit.FitsPlain(System.Text.Encoding.UTF8.GetString(previous), plainType));
            else
                writer.Restore(name);
            var restored = writer.Commit()[name];

            ctx.Console.Out.WriteLine($"\n✓ Secret '{name}' restored to its previous value (a new version; the value it replaced is now the previous one).");
            if (restored?.BurnedAt is not null)
                ctx.Console.Out.WriteLine($"  ⚠ That value was burned ({BurnedCommand.OneLine(restored.BurnReason ?? "no reason given")}); the burn is outstanding again. Rotate it once the service uses it.");
            ctx.Console.Out.WriteLine("  Remember to update the external system that uses it.");
            if (!fits)
                ctx.Console.Error.WriteLine(PlainTypeWrites.Warning(name, plainType!));
            return 0;
        }
        finally
        {
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, writer.FormatTwoDecoded, FormatTwoUse.Write);
        }
    }

    /// <summary>
    /// Brief T60 (#312): <c>restore NAME --discarded [--stamp S]</c>, the value a merge set aside as a new version (the
    /// entry is retired and its own burn is outstanding again). No per-secret warning (ruling R17: it acts on the entry).
    /// </summary>
    private static int RestoreDiscarded(CommandContext ctx, string name, string? stamp)
    {
        var config = ctx.Storage.LoadConfig();
        var key = ctx.Unlock(config);
        using var writer = ctx.OpenVaultForWrite(key);
        try
        {
            var deleted = writer.Record(name) is { Type: TswapCore.Keyring.RecordType.Tombstone };
            var version = writer.RestoreDiscarded(name, stamp, ctx.Time.GetUtcNow().UtcDateTime);
            var restored = writer.Commit()[name];

            var printable = Validation.Printable(name);
            ctx.Console.Out.WriteLine(
                $"\n✓ Secret '{printable}' restored to the value machine {ConflictWarnings.Short(version)} wrote at {ConflictWarnings.Time(version)}, " +
                "which a merge had set aside " +
                (deleted ? "(the secret is back)." : "(a new version; the value it replaced is now the previous one)."));
            if (restored?.BurnedAt is not null)
                ctx.Console.Out.WriteLine(
                    $"  ⚠ That value was burned ({(restored.BurnReason is { } reason ? BurnedCommand.OneLine(reason) : "no reason given")}); " +
                    "the burn is outstanding again. Rotate it once the service uses it.");
            ctx.Console.Out.WriteLine("  Remember to update the external system that uses it.");
            return 0;
        }
        finally
        {
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, writer.FormatTwoDecoded, FormatTwoUse.Write);
        }
    }

    /// <summary>The accepted forms (each starts with NAME; code review t5r1), or null for any other (a usage error).</summary>
    private static (string Name, bool Discarded, string? Stamp)? Parse(string[] args)
    {
        if (args is not [var first, ..] || first.StartsWith("--", StringComparison.Ordinal))
            return null;
        string? name = null, stamp = null;
        var discarded = false;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--discarded":
                    if (discarded) return null;
                    discarded = true;
                    break;
                case "--stamp":
                    if (stamp is not null || i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal)) return null;
                    stamp = args[++i];
                    break;
                default:
                    if (args[i].StartsWith("--", StringComparison.Ordinal) || name is not null) return null;
                    name = args[i];
                    break;
            }
        }
        if (name is null || (stamp is not null && !discarded))
            return null;
        return (name, discarded, stamp);
    }
}
