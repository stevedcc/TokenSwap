using System.Runtime.InteropServices;
using TswapCore;
using TswapCore.Totp;

namespace TswapCli.Commands;

public sealed class ApplyCommand : ICliCommand
{
    public string Name => "apply";
    public string HelpUsage => "apply <file>";
    public string Description => "Print a file with # tswap: markers filled in (human use; agents: run … {{@file}})";
    public bool RequiresSudo => true;
    public bool PrintsSecretValues => true;

    public int Execute(CommandContext ctx, string[] args)
    {
        var filePath = CliArgs.Only(args, $"{ctx.Prefix} apply <file>");

        ctx.RequireSudo("apply",
            $"Agents: do not use sudo. To use a file with secrets in a command, run:\n  {ctx.Prefix} run … {{{{@file}}}}\n(for Helm: {ctx.Prefix} run helm upgrade --install app ./chart -f {{{{@values.yaml}}}})");

        if (!File.Exists(filePath))
            throw new TswapException($"File not found: {Validation.TerminalSafeLine(filePath)}");

        var config = ctx.Storage.LoadConfig();
        var key = ctx.Unlock(config);
        // Brief T16-S2: only the records its markers name, and only the value versions it fills in.
        using var view = ctx.OpenVault(key);
        try
        {
            var (content, bom) = MarkerFile.Read(filePath);
            // Brief T58 (D7): markers are filled as run's {{@file}} fills them (codes for otpauth records); the seed is get's.
            var values = new CommandValues(view, ctx.Time.GetUtcNow(), ctx.Prefix, ctx.Os == OSPlatform.Windows)
            {
                Using = n => ConflictWarnings.ForSecret(ctx, view.Record(n)),
            };
            var applied = Apply.ApplySecrets(content, values, warnings: ctx.Console.Error, fileName: filePath);
            ctx.Console.Out.Write(bom + applied);
            return 0;
        }
        finally
        {
            // Also when a later marker fails: the records used so far were decrypted (owner decision 1).
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, view.FormatTwoDecoded, FormatTwoUse.Substitute);
        }
    }
}
