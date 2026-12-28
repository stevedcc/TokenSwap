using TswapCore;

namespace TswapCli;

/// <summary>
/// Dispatches a command and maps exceptions to exit codes, printing errors to the
/// context's console. Shared by the composition root and the in-process test harness
/// so both exercise the exact same error-to-exit-code behaviour.
/// </summary>
public static class CliRunner
{
    public static int Run(CommandContext ctx, string[] args)
    {
        try
        {
            return CommandRegistry.Dispatch(ctx, args);
        }
        catch (OperationCanceledException)
        {
            ctx.Console.Error.WriteLine("Cancelled.");
            return 130;
        }
        catch (TswapException ex)
        {
            PrintError(ctx.Console, ex.Message);
            WriteIfFolderGone(ctx);
            return ex.ExitCode;
        }
        catch (Exception ex)
        {
            // #482: a file error's text names the path as given, and Unix allows a line feed in one.
            PrintError(ctx.Console, ex is IOException or UnauthorizedAccessException ? Validation.TerminalSafeLine(ex.Message) : ex.Message);
            WriteIfFolderGone(ctx);
            return 1;
        }
        finally
        {
            // Every vault key this command unlocked is zeroed once the command is done (brief T17 ruling 8 for a key
            // the agent handed it).
            ctx.ZeroVaultKeys();
        }
    }

    /// <summary>
    /// #474: the one error line both <see cref="Run"/> and <see cref="CliHost"/>'s composition catches print. An
    /// exception's message can name a caller-supplied path, so it goes through <see cref="Validation.TerminalSafe"/>.
    /// </summary>
    internal static void PrintError(IConsole console, string message) =>
        console.Error.WriteLine($"\n❌ Error: {Validation.TerminalSafe(message)}");

    /// <summary>Brief T56 (#382): after an error, says when the current folder no longer exists (the error rarely does).</summary>
    private static void WriteIfFolderGone(CommandContext ctx)
    {
        if (CurrentFolder.IsGone(ctx.Env.CurrentDirectory))
            ctx.Console.Error.WriteLine(CurrentFolder.GoneText);
    }
}
