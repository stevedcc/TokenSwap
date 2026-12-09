using System.Security.Cryptography;
using System.Text;
using TswapCore;
using TswapCore.Extract;
using TswapCore.Fingerprints;

namespace TswapCli.Commands;

/// <summary>
/// Brief B3c (#171), D1: <c>sudo tswap extract rule add attach-setting &lt;location&gt;</c> and <c>rule move attach-setting
/// &lt;old&gt; &lt;new&gt;</c>. The checks (D3), the rules file before the vault, the vault read-only, the location read once
/// (D5), the typed answer on the terminal (D2, D4), the write under the lock (D6), then the record line on the terminal
/// and the stdout line. Nothing is read from stdin. Every refusal is exit 1 with nothing written.
/// </summary>
internal static class ExtractAttachRule
{
    public const string CancelText = "cancelled; nothing was recorded.";

    public const string TakenOverText = "the terminal was taken over during the read; nothing was recorded.";

    public const string PastedText = "that answer was pasted or held control characters; type the value by hand. Nothing was recorded.";

    public const string RulesChangedText = "the rules changed while rule move ran; nothing was recorded. Run it again.";

    private static string Shown(string location) => OutputRedaction.Path(location).Text;

    public static string Mismatch(string location) =>
        $"the value typed doesn't match the value at {Shown(location)}; nothing was recorded. If you typed it from the file, the file may have been changed: check it against a source the agent can't write.";

    public static string MacMismatch(string oldLocation) =>
        $"the value typed doesn't match the value recorded for {Shown(oldLocation)}, or the vault key changed; nothing was recorded. Use rule add at the new location.";

    public static string RecordedNotShown(string location) =>
        $"'{Shown(location)}' was recorded in attach_settings, but its confirmation couldn't be shown; check it with tswap extract rule list.";

    public static string NoOldEntry(string oldLocation) => $"{Shown(oldLocation)} has no attach entry; nothing was recorded.";

    public static string NewTaken(string newLocation) =>
        $"{Shown(newLocation)} has an attach entry already; remove it first or use rule add there. Nothing was recorded.";

    /// <summary>Test seam: called inside the post-rename block (D1.7), before the record line.</summary>
    internal static Action? AfterRename;

    /// <summary>D4's prompt: five lines, each made terminal-safe; the last ends without a line feed.</summary>
    internal static string Prompt(string location) => string.Join("\n",
        Validation.TerminalSafeLine($"Type the setting value you expect at {location}, by hand and from memory (don't paste)."),
        Validation.TerminalSafeLine("If you have to open the file or the repository to find it, you are trusting what is there: cancel,"),
        Validation.TerminalSafeLine("and take it from a source the agent can't write."),
        Validation.TerminalSafeLine("It will be kept as a field on its secret, visible to anyone who can run 'tswap field show'."),
        Validation.TerminalSafeLine("It isn't echoed; an empty line cancels: "));

    /// <summary>rule add attach-setting (D1).</summary>
    public static int Add(CommandContext ctx, string location) => Run(ctx, "add", location, null);

    /// <summary>rule move attach-setting (D7).</summary>
    public static int Move(CommandContext ctx, string oldLocation, string newLocation) => Run(ctx, "move", newLocation, oldLocation);

    private static int Run(CommandContext ctx, string verb, string location, string? oldLocation)
    {
        // 1. The checks, then the rules file before the vault and the prompt.
        var (terminal, invokingUid) = AttachRuleChecks.Check(ctx, verb, oldLocation is null ? [location] : [oldLocation, location]);
        using var _ = terminal;
        var current = CurrentRules();
        AttachEntry? oldEntry = null;
        if (oldLocation is not null)
        {
            oldEntry = current.AttachSettings.FirstOrDefault(e => e.Location == oldLocation)
                ?? throw new TswapException(NoOldEntry(oldLocation));
            if (current.AttachSettings.Any(e => e.Location == location))
                throw new TswapException(NewTaken(location));
        }

        // 2. The vault, read-only (no writer); its own lines held until the matcher exists.
        var store = ctx.Storage as RecordVaultStore ?? throw new TswapException("This command needs a record vault.");
        var command = "extract rule " + verb;
        var held = new HeldOutput();
        var scope = store.HoldWarnings(held, held.Hold);
        VaultView? view = null;
        FingerprintKeys? keys = null;
        AttachMacKey? attachKey = null;
        SecretMatcher? matcher = null;
        var recorded = false;
        // D1.7's text, made through the matcher while its keys live (the finally disposes them before the catch below runs).
        var recordedNotShown = RecordedNotShown(location);
        try
        {
            try
            {
                var config = ctx.Storage.LoadConfig();
                var key = ctx.Unlock(config);
                view = ctx.OpenVault(key, held);
                keys = FingerprintKeys.Derive(key);
                attachKey = AttachMacKey.Derive(key);
                matcher = FingerprintRedaction.Matcher(ctx, view, keys, command, changesFile: false);
                recordedNotShown = matcher.RedactName(recordedNotShown);
                try
                {
                    // 3-4. The location, read once, and the suggestion (a view without the attach key).
                    var vault = new ExtractVaultView(view, keys, matcher);
                    var read = AttachLocationRead.Read(location, invokingUid, vault, ctx.Env.CurrentDirectory(),
                        line => ctx.Console.Error.WriteLine(line));
                    // 5. The typed answer.
                    Answer(terminal, location, read.Value);
                    if (oldEntry is not null && !AttachMac.Matches(attachKey, oldEntry, read.Value))
                        throw new TswapException(MacMismatch(oldEntry.Location));
                    // 6. The write under the lock.
                    var changed = false;
                    var line = DetectionRulesFile.ChangeAttach(c =>
                    {
                        var decision = oldEntry is null ? DecideAdd(c, location, read.Value, attachKey) : DecideMove(c, oldEntry, location);
                        changed = decision.NewContent is not null;
                        return decision;
                    }, w => ctx.Console.Error.WriteLine(w));
                    recorded = changed;
                    // 7. The record line on the terminal, then the stdout line.
                    if (changed)
                    {
                        AfterRename?.Invoke();
                        terminal.Write(RecordLine(location, oldEntry?.Location, read) + "\n");
                    }
                    ctx.Console.Out.WriteLine(line);
                    return 0;
                }
                catch (TswapException ex) when (!recorded)
                {
                    // B6's post-matcher rule: a message is printed only through the vault matcher's RedactName.
                    throw new TswapException(matcher.RedactName(ex.Message), ex.ExitCode, ex);
                }
            }
            finally
            {
                try
                {
                    FlushHeld(ctx, held, view, matcher, recorded);
                }
                finally
                {
                    scope.Dispose();
                    keys?.Dispose();
                    attachKey?.Dispose();
                    view?.Dispose();
                }
            }
        }
        catch (Exception ex) when (recorded)
        {
            // D1.7 (GLM r2 M3): after the rename, any failure is this exit 3, never the catch-all's "nothing was changed"; a
            // cancellation too (review r2, MiMo F3: the entry is written whatever ended the command).
            throw new TswapException(recordedNotShown, 3, ex);
        }
    }

    /// <summary>The held vault lines; on a refusal before the write a flush failure is dropped (an error is in flight).</summary>
    private static void FlushHeld(CommandContext ctx, HeldOutput held, VaultView? view, SecretMatcher? matcher, bool recorded)
    {
        try
        {
            ExtractCommand.FlushAll(ctx, held, view, matcher);
        }
        catch (Exception e) when (!recorded && matcher is not null && e is not OperationCanceledException)
        {
            // An error is in flight, or nothing was written; this one can't be redacted into it, so it is dropped.
        }
    }

    /// <summary>D1.1: the current rules file (trusted and valid), read before the vault and the prompt; missing is empty.</summary>
    private static RulesContent CurrentRules()
    {
        var location = DetectionRulesFile.Current;
        var (bytes, _, reason, missing) = DetectionRulesFile.ReadTrusted(location);
        if (missing)
            return RulesContent.Empty;
        if (reason is not null)
            throw new TswapException(DetectionRulesFile.Refusal(reason));
        try
        {
            var (content, error) = DetectionRulesFile.Validate(bytes!, location.Path, operatorFile: true, _ => { });
            if (error is not null)
                throw new TswapException(DetectionRulesFile.Refusal(error.TrimEnd('.')));
            return content!;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>D4: the answer read on the terminal and checked; its bytes zeroed whatever happens.</summary>
    private static void Answer(ITerminal terminal, string location, string value)
    {
        var answer = terminal.ReadAnswer(Prompt(location));
        var bytes = answer.Line;
        try
        {
            switch (answer.Outcome)
            {
                case AnswerOutcome.NotForeground:
                    throw new TswapException(AttachRuleChecks.ForegroundRefusal);
                case AnswerOutcome.TakenOver:
                    throw new TswapException(TakenOverText);
                case AnswerOutcome.EndOfInput:
                    throw new TswapException(CancelText);
            }
            if (bytes is null || bytes.Length == 0)
                throw new TswapException(CancelText);
            // Every setting shape is printable ASCII: any other byte (ESC of a paste marker or a terminal's reply included)
            // refuses, which makes the marker rule a subset.
            if (bytes.Any(b => b is < 0x20 or > 0x7e) || Holds(bytes, [0x1b, 0x5b, 0x32, 0x30, 0x30, 0x7e])
                || Holds(bytes, [0x1b, 0x5b, 0x32, 0x30, 0x31, 0x7e]))
                throw new TswapException(PastedText);
            if (!AnswerMatches(bytes, value))
                throw new TswapException(Mismatch(location));
        }
        finally
        {
            if (bytes is not null)
                CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static bool Holds(byte[] bytes, ReadOnlySpan<byte> marker) => bytes.AsSpan().IndexOf(marker) >= 0;

    /// <summary>
    /// D4: the answer's bytes decoded (UTF-8, ASCII's superset) and both sides normalised to NFC, compared ordinally. The
    /// NFC step is defence in depth: through the command both sides are printable ASCII.
    /// </summary>
    internal static bool AnswerMatches(byte[] answer, string value) =>
        string.Equals(Encoding.UTF8.GetString(answer).Normalize(NormalizationForm.FormC), value.Normalize(NormalizationForm.FormC),
            StringComparison.Ordinal);

    /// <summary>D6 add: an entry here keeps its id (an equal MAC is no change); otherwise a fresh id, drawn again while taken.</summary>
    private static ContentChange DecideAdd(RulesContent current, string location, string value, AttachMacKey key)
    {
        var attach = current.AttachSettings.ToList();
        var index = attach.FindIndex(e => e.Location == location);
        if (index >= 0)
        {
            if (AttachMac.Matches(key, attach[index], value))
                return new ContentChange(null, $"'{Shown(location)}' already holds this value in attach_settings; nothing changed.");
            attach[index] = attach[index] with { ValueMac = AttachMac.Compute(key, attach[index].Id, value) };
        }
        else
        {
            string id;
            do
                id = AttachRuleChecks.RandomId();
            while (attach.Any(e => e.Id == id));
            attach.Add(new AttachEntry(id, location, AttachMac.Compute(key, id, value)));
        }
        return new ContentChange(current with { AttachSettings = attach },
            $"Added '{Shown(location)}' to attach_settings in {Shown(DetectionRulesFile.Current.Path)}.");
    }

    /// <summary>D6 move: the old entry unchanged since the first read and the new location free, else nothing is recorded.</summary>
    private static ContentChange DecideMove(RulesContent current, AttachEntry oldEntry, string location)
    {
        var attach = current.AttachSettings.ToList();
        var index = attach.FindIndex(e => e.Location == oldEntry.Location);
        if (index < 0 || attach[index].Id != oldEntry.Id || attach[index].ValueMac != oldEntry.ValueMac || attach.Any(e => e.Location == location))
            throw new TswapException(RulesChangedText);
        attach[index] = attach[index] with { Location = location };
        return new ContentChange(current with { AttachSettings = attach },
            $"Moved '{Shown(oldEntry.Location)}' to '{Shown(location)}' in attach_settings in {Shown(DetectionRulesFile.Current.Path)}.");
    }

    /// <summary>D4's record line, the one disclosure of the value, on the terminal only.</summary>
    private static string RecordLine(string location, string? oldLocation, AttachLocationRead.LocationRead read)
    {
        var head = oldLocation is null ? $"Recorded {location} = {read.Value}" : $"Moved {oldLocation} to {location} = {read.Value}";
        var beside = read.Targets.Count == 0
            ? "beside no secret yet (it attaches once one is there)."
            : "beside " + string.Join(", ", read.Targets.Select(t => t.KeyPath.Text)) + ".";
        return Validation.TerminalSafeLine(head + ", " + beside);
    }
}
