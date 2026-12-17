using TswapCore;

namespace TswapCli;

/// <summary>Taking a boolean flag out of a command's arguments, in the two ways commands accept one.</summary>
internal static class CliArgs
{
    /// <summary>
    /// Whether <paramref name="flag"/> is anywhere in <paramref name="args"/>, any number of times; when it is,
    /// <paramref name="args"/> becomes the arguments without it.
    /// </summary>
    public static bool Consume(ref string[] args, string flag)
    {
        if (!args.Contains(flag))
            return false;
        args = [.. args.Where(a => a != flag)];
        return true;
    }

    /// <summary>Takes the flag <paramref name="name"/> out of <paramref name="args"/>; twice is a usage error.</summary>
    public static (string[] Remaining, bool Present) TakeFlag(string[] args, string name, string usage)
    {
        var count = args.Count(a => a == name);
        if (count > 1)
            throw new UsageException(usage);
        return (count == 0 ? args : [.. args.Where(a => a != name)], count == 1);
    }
}
