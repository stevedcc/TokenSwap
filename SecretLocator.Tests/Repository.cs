namespace SecretLocator.Tests;

/// <summary>The checked-out repository the tests were built from, for the files they compare the code with.</summary>
internal static class Repository
{
    public static string Root()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (Directory.EnumerateFiles(dir.FullName, "*.slnx").Any())
                return dir.FullName;
        throw new InvalidOperationException("no .slnx above " + AppContext.BaseDirectory);
    }
}
