using TswapCore;

namespace TswapCli.Commands;

/// <summary>
/// Brief T6 decision 7 (#8): <c>rotate &lt;name&gt; [length]</c> writes a new random value for an
/// existing secret as a newer version (like <c>create</c>: never displayed, <see cref="Config.RngMode"/>
/// respected). No delete, no gap. Sudo unless the secret is burned (see <see cref="SecretRotation"/>);
/// listed with the no-sudo commands because rotating a burned secret is the agent's job.
/// </summary>
public sealed class RotateCommand : ICliCommand
{
    public string Name => "rotate";
    public string HelpUsage => "rotate <name> [len] [--field FIELD=VALUE]… [--fields JSON|@FILE] [--by LABEL]";
    public string Description => "Replace a secret with a new random value (no display); sudo unless it is burned; --field (repeatable) or --fields sets plain fields in the same write, --by labels that change";
    public bool RequiresSudo => false;

    public int Execute(CommandContext ctx, string[] args)
    {
        using var fields = ValueCommandFields.Take(args, () => new UsageException($"{ctx.Prefix} rotate <name> [length]"), out args);
        if (args.Length is < 1 or > 2 || args.Any(a => a.StartsWith("--", StringComparison.Ordinal)))
            throw new UsageException($"{ctx.Prefix} rotate <name> [length]");
        var name = args[0];
        int? given = null;
        if (args.Length == 2)
        {
            if (!int.TryParse(args[1], out var parsed))
                throw new TswapException($"Invalid length '{args[1]}'. Length must be a whole number.");
            given = parsed;
        }

        Validation.ValidateName(name);
        // Today's bounds first (no type allows a length outside them); a plain-type's own range is checked once it is known.
        Validation.ValidateLength(given ?? 32);

        fields.ResolveWho(ctx);
        var config = ctx.Storage.LoadConfig();
        var key = ctx.Unlock(config);
        // Brief T16-S2b: only this record is read; brief T58 (#374): its current value is decrypted once, to refuse a
        // TOTP seed, and no other value.
        using var writer = ctx.OpenVaultForWrite(key);
        try
        {
            var existing = SecretRotation.Check(ctx, writer, name, "rotate");
            // Brief T60 (#312), Task 4: on the record as opened, before staging.
            ConflictWarnings.ForSecret(ctx, writer.Record(name));

            // Brief T73 (D9): this call's plain-type, else the stored one, decides how the value is generated.
            var plainType = PlainTypeWrites.Effective(fields, writer, name);
            string value;
            string detail;
            if (plainType is null)
            {
                RefuseTotpSeed(ctx, writer, name, current: null);
                var length = given ?? 32;
                value = CreateCommand.GenerateValue(ctx, config, length);
                detail = $"new {length}-char random value";
            }
            else
            {
                if (!SecretLocator.Yaml.YamlTypes.TryParsePlainType(plainType, out _, out _))
                    throw PlainTypeWrites.Unreadable(name, plainType);
                if (CreateCommand.RangeFor(plainType) is not var (min, max, _))
                    throw new TswapException(
                        $"'{name}' is a {plainType} value written unquoted; tswap can't generate one. Store a new value with 'tswap ingest --rotate {name}'.");
                if (given is { } n && (n < min || n > max))
                    throw new TswapException(CreateCommand.PlainTypeLengthRefusal(n, plainType, min, max));
                // The current value's bytes are read once, for the TOTP check and (without a length) its length.
                var current = writer.ReadCurrentValue(name);
                int? currentLength;
                try
                {
                    RefuseTotpSeed(ctx, writer, name, current);
                    currentLength = current is null ? null : ScalarCount(current);
                }
                finally
                {
                    if (current is not null)
                        System.Security.Cryptography.CryptographicOperations.ZeroMemory(current);
                }
                var length = given ?? currentLength ?? -1;
                if (length < min || length > max)
                    throw new TswapException(
                        $"Give a length: the current value of '{name}' can't set it for plain-type {plainType} ({min} to {max} characters).");
                value = CreateCommand.GenerateValue(ctx, config, length, CreateCommand.SetsFor(plainType));
                detail = $"new random value of plain-type {plainType}";
            }
            SecretRotation.Write(ctx, key, writer, fields, name, value, "rotate");
            SecretRotation.Report(ctx, name, existing, detail);
            fields.Report(ctx, warnIfValueInAField: true);
            ValueWarnings.WarnIfShort(ctx, name, value);
            return 0;
        }
        finally
        {
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, writer.FormatTwoDecoded + fields.FormatTwoDecoded, FormatTwoUse.Write);
        }
    }

    /// <summary>
    /// Brief T58 (decision D9): a TOTP seed comes from the issuer, so a random value can't replace it. Decided from the
    /// decrypted current value, marked or not (a record written before 0.3.3 carries no mark); a section that can't be
    /// decrypted doesn't refuse (T16-S2b owner decision 8: a damaged seed can't be lost further).
    /// </summary>
    private static void RefuseTotpSeed(CommandContext ctx, VaultWriter writer, string name, byte[]? current)
    {
        // Brief T73: a caller that has read the bytes already passes them (and zeroes them itself).
        var value = current ?? writer.ReadCurrentValue(name);
        if (value is null)
            return;
        try
        {
            // #454: an export link is no seed, and its accounts belong in secrets of their own.
            if (TswapCore.Totp.OtpAuthUri.IsExportLink(value))
                throw new TswapException(
                    $"'{name}' holds {TswapCore.Totp.OtpAuthUri.ExportLinkText}: 'rotate' would replace it with a random value. " +
                    $"Store each account's otpauth://totp/ URI on its own, with '<source> | {ctx.Prefix} ingest <name>', " +
                    $"or put one of them in its place with '<source> | {ctx.Prefix} ingest --rotate {name}'.");
            if (TswapCore.Totp.ValueKinds.Classify(value) != TswapCore.Totp.ValueKind.None)
                throw new TswapException(
                    $"'{name}' holds a TOTP seed, which comes from the issuer: 'rotate' would replace it with a random value. " +
                    $"Store the new seed with '<source> | {ctx.Prefix} ingest --rotate {name}'.");
        }
        finally
        {
            if (current is null)
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(value);
        }
    }

    /// <summary>Brief T73: the number of Unicode scalars in UTF-8 <paramref name="bytes"/>, without making a string.</summary>
    private static int ScalarCount(ReadOnlySpan<byte> bytes)
    {
        var count = 0;
        while (!bytes.IsEmpty)
        {
            System.Text.Rune.DecodeFromUtf8(bytes, out _, out var consumed);
            bytes = bytes[consumed..];
            count++;
        }
        return count;
    }
}
