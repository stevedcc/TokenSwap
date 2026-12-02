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
            ctx.Console.Error.WriteLine($"\n❌ Error: {Validation.TerminalSafe(ex.Message)}"); // #474
            WriteIfFolderGone(ctx);
            return ex.ExitCode;
        }
        catch (Exception ex)
        {
            ctx.Console.Error.WriteLine($"\n❌ Error: {Validation.TerminalSafe(ex.Message)}"); // #474
            WriteIfFolderGone(ctx);
            return 1;
        }
        finally
        {
            // Brief T17 ruling 8: a vault key the agent handed this command is zeroed once the command is done.
            ctx.ZeroAgentKeys();
        }
    }

    /// <summary>Brief T56 (#382): after an error, says when the current folder no longer exists (the error rarely does).</summary>
    private static void WriteIfFolderGone(CommandContext ctx)
    {
        if (CurrentFolder.IsGone(ctx.Env.CurrentDirectory))
            ctx.Console.Error.WriteLine(CurrentFolder.GoneText);
    }
}
