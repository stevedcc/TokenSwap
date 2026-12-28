using TswapCore;

namespace TswapCli.Commands;

public sealed class BurnCommand : ICliCommand
{
    public string Name => "burn";
    public string HelpUsage => "burn <name> [reason]";
    public string Description => "Mark a secret as burned";
    public bool RequiresSudo => false;

    public int Execute(CommandContext ctx, string[] args)
    {
        // #503: a reason is free text, but a word such as --dry-run is a flag burn doesn't have, never a reason:
        // the burn would stay, with that text as its record. A quoted reason that holds such a word is one argument.
        if (args is not [var name, ..] || args.Any(a => a.StartsWith("--", StringComparison.Ordinal)))
            throw new UsageException($"{ctx.Prefix} burn <name> [reason]");
        var reason = args.Length >= 2 ? string.Join(" ", args.Skip(1)) : null;

        Validation.ValidateName(name);
        var config = ctx.Storage.LoadConfig();
        var key = ctx.Unlock(config, warnIfNoTouch: false);
        // Brief T16-S2b: only this record is read; a burn copies every value section, decrypting none.
        using var writer = ctx.OpenVaultForWrite(key);
        try
        {
            if (writer.Find(name) is not { } existing)
            {
                writer.ThrowIfUnreadable(name);
                throw new TswapException($"Secret '{name}' not found");
            }
            // Brief T60 (#312), Task 4: on the record as opened, before staging.
            ConflictWarnings.ForSecret(ctx, writer.Record(name));

            if (existing.BurnedAt.HasValue)
            {
                var originalReason = BurnedCommand.OneLine(existing.BurnReason ?? "(no reason given)");
                throw new TswapException($"Secret '{name}' is already burned (since {existing.BurnedAt:yyyy-MM-dd HH:mm}: {originalReason})");
            }

            writer.Burn(name, reason);
            writer.Commit();

            ctx.Console.Out.WriteLine($"\n⚠ Secret '{name}' marked as BURNED");
            ctx.Console.Out.WriteLine("  This secret should be rotated as soon as possible.");
            return 0;
        }
        finally
        {
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, writer.FormatTwoDecoded, FormatTwoUse.Write);
        }
    }
}
