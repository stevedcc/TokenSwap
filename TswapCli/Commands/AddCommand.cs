using TswapCore;

namespace TswapCli.Commands;

public sealed class AddCommand : ICliCommand
{
    public string Name => "add";
    public string HelpUsage => "add <name> [--field FIELD=VALUE]… [--fields JSON|@FILE] [--by LABEL]";
    public string Description => "Add a secret (user-provided value); --field (repeatable) or --fields sets plain fields in the same write, --by labels that change";
    public bool RequiresSudo => true;

    public int Execute(CommandContext ctx, string[] args)
    {
        using var fields = ValueCommandFields.Take(args, () => new UsageException($"{ctx.Prefix} add <name>"), out args);
        if (args is not [var name, ..])
            throw new UsageException($"{ctx.Prefix} add <name>");

        Validation.ValidateName(name);
        ctx.RequireSudo("add");
        fields.ResolveWho(ctx);
        var config = ctx.Storage.LoadConfig();

        ctx.Console.Out.Write($"Secret value for '{name}': ");
        var value = ctx.Console.ReadPassword();
        ctx.Console.Out.Write("Confirm value: ");
        var confirm = ctx.Console.ReadPassword();

        if (value != confirm)
            throw new TswapException("Values don't match");

        var key = ctx.Unlock(config);
        // Brief T16-S2b: only this name's record is read; whether the value changed is decided from
        // its stored fingerprints (one value is decrypted only when they can't tell).
        using var writer = ctx.OpenVaultForWrite(key);
        try
        {
            // Brief T60 (#312), Task 4: on the record as opened, before staging.
            ConflictWarnings.ForSecret(ctx, writer.Record(name));
            var plainType = PlainTypeWrites.Effective(fields, writer, name);
            fields.Stage(ctx, key, writer, name, value, ctx.Time.GetUtcNow().UtcDateTime, always: false, "add");
            writer.Commit();

            ctx.Console.Out.WriteLine($"\n✓ Secret '{name}' added successfully");
            fields.Report(ctx, warnIfValueInAField: true);
            // Brief T73 (D9): stored anyway; warned when it can't be written unquoted as its plain-type.
            PlainTypeWrites.WarnIfNotFitting(ctx, name, plainType, value);
            // Owner decision 5: stored as typed, but trailing whitespace is usually a paste mistake, and
            // run can't always mask such a value. The secret and the reason only: never the value or its length.
            if (Validation.EndsInWhitespace(value))
                ctx.Console.Error.WriteLine(
                    $"Warning: the value of '{name}' ends in whitespace (or is only whitespace). That is usually a paste mistake, and " +
                    $"'run' can't always mask such a value in a command's output. If it wasn't meant, run " +
                    $"{ElevatedCommand.For(ctx.Prefix, $"add {name}")} again.");
            // Brief T21 (#314): after the whitespace warning, also when the value was already stored.
            ValueWarnings.WarnIfShort(ctx, name, value);
            return 0;
        }
        finally
        {
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, writer.FormatTwoDecoded + fields.FormatTwoDecoded, FormatTwoUse.Write);
        }
    }
}
