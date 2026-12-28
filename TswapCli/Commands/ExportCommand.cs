using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TswapCore;

namespace TswapCli.Commands;

public sealed class ExportCommand : ICliCommand
{
    public string Name => "export";
    public string HelpUsage => "export <file>";
    public string Description => "Export all secrets to an encrypted backup";
    public bool RequiresSudo => true;

    /// <summary>Brief T16-S1 (ruling 5): a user can always take their secrets out of a classic vault.</summary>
    public bool WorksOnClassicVault => true;

    public const string ShortPassphraseWarning =
        "Warning: this export passphrase is shorter than 12 characters; a longer one is much harder to guess.";

    /// <summary>
    /// Brief T60 (#312), Task 5: export's stderr lines about values a merge set aside: the warning naming
    /// <paramref name="names"/> (when any), then one line per record (<paramref name="unreadableFiles"/>, hashed names) its
    /// metadata view couldn't read, so it can't tell whether that record holds such a value (fail closed).
    /// </summary>
    internal static IReadOnlyList<string> ConflictWarningLines(IReadOnlyList<string> names, IReadOnlyList<string> unreadableFiles)
    {
        List<string> lines = [];
        if (names.Count == 1)
            lines.Add($"Warning: 1 secret has a value a merge set aside ({names[0]}); this export doesn't include it, nor the record's lineage " +
                "of dropped values, so after an import a value dropped earlier can come back from a stale copy. Restore or clear it first if it matters.");
        else if (names.Count > 1)
            lines.Add($"Warning: {names.Count} secrets have values a merge set aside ({string.Join(", ", names)}); this export doesn't include " +
                "them, nor the record's lineage of dropped values, so after an import a value dropped earlier can come back from a stale " +
                "copy. Restore or clear them first if they matter.");
        foreach (var file in unreadableFiles)
            lines.Add($"Warning: record {file} couldn't be read without its values, so this export can't tell whether it holds a value a merge set aside.");
        return lines;
    }

    public int Execute(CommandContext ctx, string[] args)
    {
        var path = CliArgs.Only(args, $"sudo {ctx.Prefix} export <file>");

        ctx.RequireSudo("export");

        if (File.Exists(path))
        {
            var overwrite = YesNo.Ask(ctx.Console.Error.Write, ctx.Console.ReadLine, $"File '{Validation.TerminalSafeLine(path)}' already exists. Overwrite?", defaultAnswer: null);
            if (ctx.Console.IsInputRedirected) ctx.Console.Error.WriteLine();
            if (!overwrite)
                throw new TswapException("Export cancelled.");
        }

        ctx.Console.Error.Write("Export passphrase: ");
        var passphrase = ctx.Console.ReadPassword(ctx.Console.Error);
        if (passphrase.Length == 0)
            throw new TswapException($"An empty passphrase can't protect an export. Run 'sudo {ctx.Prefix} export' again.");
        // Brief T54: both readings in NFC, so a confirmation typed in the other spelling matches and the key
        // derives from the spelling every import tries first.
        passphrase = ExportCrypto.NormalisePassphrase(passphrase);
        ctx.Console.Error.Write("Confirm passphrase: ");
        var confirm = ExportCrypto.NormalisePassphrase(ctx.Console.ReadPassword(ctx.Console.Error));
        if (!string.Equals(passphrase, confirm, StringComparison.Ordinal))
            throw new TswapException("Passphrases don't match");
        // As for a short vault password: a warning, never a refusal. The file holds every name and value, and is made to
        // leave the machine. The passphrase is in NFC here, so its characters are counted as the vault password's are.
        if (passphrase.EnumerateRunes().Count() < VaultPasswordChoice.ShortPasswordWarningLength)
            ctx.Console.Error.WriteLine(ShortPassphraseWarning);

        var config = ctx.Storage.LoadConfig();
        var key = ctx.Unlock(config);
        var db = ctx.LoadSecrets(key);
        db.ThrowIfAnyUnreadable("export");

        var salt = RandomNumberGenerator.GetBytes(32);
        var kdf = ExportCrypto.DefaultArgon2idParams;
        // The key and the plaintext (every name and value) are zeroed once the ciphertext is made, as import zeroes its key.
        var exportKey = ExportCrypto.DeriveArgon2id(passphrase, salt, kdf);
        byte[] plaintext = [];
        byte[] ciphertext;
        try
        {
            plaintext = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(db, TswapJsonContext.Default.SecretsDb));
            ciphertext = Crypto.Encrypt(plaintext, exportKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(exportKey);
            CryptographicOperations.ZeroMemory(plaintext);
        }

        var exportFile = new ExportFile(
            ExportFile.CurrentVersion,
            ctx.Time.GetUtcNow().UtcDateTime,
            Convert.ToBase64String(salt),
            Convert.ToBase64String(ciphertext),
            kdf
        );
        ctx.WriteOutputFile(path, JsonSerializer.Serialize(exportFile, TswapJsonContext.Default.ExportFile));

        // Brief T60 (#312), Task 5: the full load skips tombstones, so the values a merge set aside are counted from metadata,
        // on a record vault only (a classic vault has none). TextWriter.Null, never null: a null writer falls back to the
        // store's (stderr), and the full load above has printed every note already.
        if (ctx.Storage is RecordVaultStore store)
        {
            using var view = new VaultView(store, key, TextWriter.Null);
            var metadata = view.LoadAll(FormatTwoRecords.SkipCountingEntries);
            var names = metadata.Records
                .Where(r => (TswapCore.Keyring.ValueLineageCodec.Read(r.Extensions).Lineage?.Discarded.Count ?? 0) > 0)
                .Select(r => Validation.Printable(r.Name) + (r.Type == TswapCore.Keyring.RecordType.Tombstone ? " (deleted)" : ""))
                .Concat(metadata.SkippedWithEntries.Select(Validation.Printable))
                .Order(StringComparer.Ordinal)
                .ToList();
            foreach (var line in ConflictWarningLines(names, metadata.Unreadable))
                ctx.Console.Error.WriteLine(line);
        }

        var nonBurned = db.Secrets.Count(kv => kv.Value.BurnedAt is null);
        var burned = db.Secrets.Count(kv => kv.Value.BurnedAt is not null);
        ctx.Console.Out.WriteLine($"\n✓ Exported {nonBurned} secret(s) to: {Validation.TerminalSafeLine(path)}");
        if (burned > 0)
            ctx.Console.Out.WriteLine($"  ({burned} burned secret(s) included — skipped on import by default; use 'sudo {ctx.Prefix} import --include-burned {Validation.TerminalSafeLine(path)}' to preserve them)");
        ctx.Console.Out.WriteLine("  Keep this file and its passphrase secure.");
        return 0;
    }
}
