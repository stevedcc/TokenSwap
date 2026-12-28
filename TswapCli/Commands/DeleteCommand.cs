using TswapCore;
using TswapCore.Keyring;

namespace TswapCli.Commands;

public sealed class DeleteCommand : ICliCommand
{
    public string Name => "delete";
    public string HelpUsage => "delete <name>";
    public string Description => "Delete a secret";
    public bool RequiresSudo => true;

    public int Execute(CommandContext ctx, string[] args)
    {
        var name = CliArgs.Only(args, $"{ctx.Prefix} delete <name>");

        // #459: a name no command accepts any more can still be stored (import didn't check names), and delete is the way
        // out: such a name is refused only once the vault turns out not to hold it.
        ctx.RequireSudo("delete");

        var config = ctx.Storage.LoadConfig();
        var key = ctx.Unlock(config);
        // Brief T16-S2b: only this record is read; one tombstone for one name, no value decrypted.
        using var writer = ctx.OpenVaultForWrite(key);
        try
        {
            // Brief T61 (round 3 I-1): an R2 name has no record, so it is refused as a rolled-back record, not "not found".
            if (writer.RolledBack(name) == Rollback.Missing)
            {
                writer.Delete(name);
                writer.Commit();
            }
            if (writer.Find(name) is null)
            {
                writer.ThrowIfUnreadable(name);
                Validation.ValidateName(name);
                throw new TswapException($"Secret '{name}' not found");
            }

            // Brief T60 (#312): the values a merge set aside that this delete drops, counted from the record as opened
            // (Commit returns no lineage). No per-secret warning (ruling R17): the line below says what happened to them.
            var lineage = writer.Record(name) is { } record ? ValueLineageCodec.Read(record.Extensions).Lineage : null;
            var dropped = lineage?.Discarded.Count ?? 0;
            var pastCap = lineage is not null
                && lineage.Retired.Concat(lineage.Discarded.Select(e => e.Version)).ToHashSet().Count > ValueLineageCodec.MaxStamps;
            writer.Delete(name);
            writer.Commit();

            ctx.Console.Out.WriteLine($"\n✓ Secret '{Validation.Printable(name)}' deleted");
            if (dropped > 0)
            {
                var values = dropped == 1 ? "1 value" : $"{dropped} values";
                ctx.Console.Out.WriteLine(pastCap
                    ? $"It also dropped {values} set aside by a merge. This record keeps only its last 64 drops, so a stale copy still " +
                      "holding an older one can bring it back, shown as open; the others can no longer be restored."
                    : dropped == 1
                        ? "It also dropped 1 value set aside by a merge; it can no longer be restored."
                        : $"It also dropped {values} set aside by a merge; they can no longer be restored.");
            }
            return 0;
        }
        finally
        {
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, writer.FormatTwoDecoded, FormatTwoUse.Write);
        }
    }
}
