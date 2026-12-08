using System.Security.Cryptography;
using System.Text;
using TswapCore;
using TswapCore.Extract;
using TswapCore.Fields;
using TswapCore.Keyring;

namespace TswapCli;

/// <summary>
/// Brief B3a (#171), D9: what extract asks of the vault writer, so tests can make any call throw (<see cref="VaultWriter"/>
/// is sealed). <see cref="IDisposable.Dispose"/> ends the write session and can throw too.
/// </summary>
internal interface IExtractVaultWriter : IDisposable
{
    SecretInfo? Find(string name);

    RecordMetadata? Record(string name);

    FieldSet? Fields(string name);

    void SetValue(string name, string value, DateTime created, IReadOnlyList<FieldEdit> fields, FieldWho who);

    void SetFields(string name, IReadOnlyList<FieldEdit> edits, FieldWho who);

    void Commit();
}

/// <summary>The real <see cref="IExtractVaultWriter"/>, over a <see cref="VaultWriter"/>.</summary>
internal sealed class ExtractVaultWriter(VaultWriter writer) : IExtractVaultWriter
{
    public SecretInfo? Find(string name) => writer.Find(name);

    public RecordMetadata? Record(string name) => writer.Record(name);

    public FieldSet? Fields(string name) => writer.Fields(name);

    public void SetValue(string name, string value, DateTime created, IReadOnlyList<FieldEdit> fields, FieldWho who) =>
        writer.SetValue(name, value, created, fields: fields, who: who);

    public void SetFields(string name, IReadOnlyList<FieldEdit> edits, FieldWho who) => writer.SetFields(name, edits, who);

    public void Commit() => writer.Commit();

    public void Dispose() => writer.Dispose();
}

/// <summary>D10: one planned file's write: rewritten, changed since the read, or not rewritten (with the replace's outcome).</summary>
internal enum FileWriteKind { Rewritten, Changed, WriteFailed }

/// <summary>D10: a planned file's outcome. <see cref="Replace"/> is null when no replace ran (changed, or a failure around it).</summary>
internal sealed record FileWrite(PlannedRewrite Rewrite, FileWriteKind Kind, ReplaceOutcome? Replace)
{
    public override string ToString() => $"FileWrite({Kind}, {Replace})";
}

/// <summary>
/// Brief B3a (#171), D9 and D10: a real run's vault write (the planning window, staging, one commit) and file writes
/// (unchanged since the read, then <see cref="DirectoryOwnerMatcher.ReplaceUserFile"/> on the real path). Every text is
/// fixed prose with holes; no exception message of its own is printed.
/// </summary>
internal static class ExtractWrite
{
    public const string VaultStageFailed = "extract couldn't prepare the vault write, so nothing was stored and no file was changed. Run extract again.";

    public const string VaultWriteFailed =
        "extract couldn't write the vault, so no file was changed. Secrets it wrote before the failure may stay stored; run extract again and it reuses them.";

    /// <summary>D9's planning-window text; the name is rendered (a vault name through RedactName).</summary>
    public static string PlanningWindow(RedactedText name) =>
        $"The vault changed while extract ran ('{name.Text}'); nothing was written. Run extract again.";

    /// <summary>D1's after-commit line: three numbers, the rest fixed prose.</summary>
    public static string PartialLine(int stored, int rewritten, int total) =>
        $"extract stopped after it stored {stored} secret(s) and rewrote {rewritten} of {total} file(s); the rewritten files now hold markers. " +
        "Don't read the files you gave it until each is checked with tswap check --plaintext.";

    /// <summary>Test seam: wraps the vault writer (a test makes any call throw).</summary>
    internal static Func<IExtractVaultWriter, IExtractVaultWriter>? WriterForTests;

    /// <summary>Test seam: runs after the scan and before the writer opens (another process changes the vault meanwhile).</summary>
    internal static Action? BeforeOpenForTests;

    /// <summary>Test seam: runs before a planned file's re-read, with its real path.</summary>
    internal static Action<string>? BeforeRereadForTests;

    /// <summary>Test seam: handed each array of rewritten bytes passed to the replace, and its real path; it may throw.</summary>
    internal static Action<string, byte[]>? WriteObserverForTests;

    /// <summary>
    /// D9: stages every planned record and commits once. Throws a <see cref="TswapException"/> (exit 1) on any failure before
    /// <c>Commit()</c> returns: the planning-window text, an internal error, or <see cref="VaultStageFailed"/> /
    /// <see cref="VaultWriteFailed"/> after the writer's own <see cref="TswapException"/> text (redacted) on stderr. Returns
    /// the committed writer, which the caller disposes inside its after-commit catch.
    /// </summary>
    public static IExtractVaultWriter WriteVault(CommandContext ctx, RecordVaultStore store, byte[] key, TextWriter held, ExtractScanResult result,
        IExtractVault vault, FieldWho who, SecretMatcher matcher)
    {
        BeforeOpenForTests?.Invoke();
        IExtractVaultWriter writer = new ExtractVaultWriter(new VaultWriter(store, key, held));
        if (WriterForTests is { } wrap)
            writer = wrap(writer);
        var committed = false;
        try
        {
            try
            {
                Stage(ctx, writer, result, vault, who);
            }
            catch (PlanningException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw Failed(ctx, ex, VaultStageFailed, matcher);
            }
            try
            {
                writer.Commit();
            }
            catch (Exception ex)
            {
                throw Failed(ctx, ex, VaultWriteFailed, matcher);
            }
            committed = true;
            return writer;
        }
        finally
        {
            if (!committed)
            {
                try
                {
                    writer.Dispose();
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // The run fails with its own text; a failing dispose adds nothing to it.
                }
            }
        }
    }

    /// <summary>A planning-window or internal refusal at staging (exit 1, its own text, never VaultStageFailed).</summary>
    private sealed class PlanningException(string message) : TswapException(message);

    private static TswapException Failed(CommandContext ctx, Exception ex, string text, SecretMatcher matcher)
    {
        // GLM r3 minor 10: the vault's own text first, redacted; any other exception prints only the line.
        if (ex is TswapException own)
            ctx.Console.Error.WriteLine(Validation.TerminalSafeLine(matcher.RedactName(own.Message)));
        return new TswapException(text, 1, ex);
    }

    private static void Stage(CommandContext ctx, IExtractVaultWriter writer, ExtractScanResult result, IExtractVault vault, FieldWho who)
    {
        var byName = result.Items.Where(i => i.SecretName is not null && i.Name is not null)
            .GroupBy(i => i.SecretName!, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
        foreach (var record in result.Records)
        {
            var item = byName[record.Name];
            // D9 (GLM I1, tombstones): a new name must be free; a reused one live and as the view read it.
            if (record.IsNew ? writer.Find(record.Name) is not null
                : writer.Record(record.Name) is not { Type: not RecordType.Tombstone } live || !live.Write.Equals(vault.WriteStamp(record.Name)))
                throw new PlanningException(PlanningWindow(item.Name!));
            // The edits again from the writer's fields, through the caps trial: a different outcome is a planning bug.
            var before = (record.IsNew ? null : writer.Fields(record.Name)) ?? new FieldSet(Stamp.Zero, []);
            if (!ExtractFields.Fits(before, record.Edits, who, record.Name))
                throw new PlanningException(ExtractPlan.VerifyFailedText(item.File.DisplayPath));
            if (record.IsNew)
                writer.SetValue(record.Name, record.Value!, ctx.Time.GetUtcNow().UtcDateTime, record.Edits, who);
            else if (record.Edits.Count > 0)
                writer.SetFields(record.Name, record.Edits, who);
        }
    }

    /// <summary>
    /// D10: each planned file in report order: unchanged since the read, then the replace on its real path, the bytes
    /// zeroed in a <c>finally</c>. Any exception but <see cref="OperationCanceledException"/> makes that file
    /// <c>write-failed</c> and the loop goes on; a cancellation marks this file and every later one <c>write-failed</c>
    /// in <paramref name="outcomes"/> and propagates.
    /// </summary>
    public static void WriteFiles(IReadOnlyList<PlannedRewrite> rewrites, IExtractFileFacts facts, List<FileWrite> outcomes)
    {
        for (var i = 0; i < rewrites.Count; i++)
        {
            var rewrite = rewrites[i];
            try
            {
                outcomes.Add(WriteOne(rewrite, facts));
            }
            catch (OperationCanceledException)
            {
                outcomes.AddRange(rewrites.Skip(i).Select(r => new FileWrite(r, FileWriteKind.WriteFailed, null)));
                throw;
            }
            catch (Exception)
            {
                outcomes.Add(new FileWrite(rewrite, FileWriteKind.WriteFailed, null));
            }
        }
    }

    private static FileWrite WriteOne(PlannedRewrite rewrite, IExtractFileFacts facts)
    {
        var entry = rewrite.File.Entry;
        var real = entry.RealPath ?? entry.FullPath;
        BeforeRereadForTests?.Invoke(real);
        ReadDigest again;
        try
        {
            again = ExtractInputs.Reread(facts, entry.FullPath);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new FileWrite(rewrite, FileWriteKind.WriteFailed, null);
        }
        if (entry.Digest is not { } digest || !again.SameAs(digest))
            return new FileWrite(rewrite, FileWriteKind.Changed, null);
        // The BOM is a character of the text, so it is written back as read.
        var bytes = Encoding.UTF8.GetBytes(rewrite.Rewritten);
        try
        {
            WriteObserverForTests?.Invoke(real, bytes);
            var outcome = DirectoryOwnerMatcher.ReplaceUserFile(real, bytes);
            return new FileWrite(rewrite, outcome.Status is ReplaceStatus.Replaced ? FileWriteKind.Rewritten : FileWriteKind.WriteFailed, outcome);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}
