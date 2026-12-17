using System.Text;
using TswapCore.Extract;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 1: a generated run on the simulated-hardware machine (<see cref="ScanFixture"/>): the vault planted
/// through the commands the tests use (ingest, ingest --rotate, burn, the set-aside helper), the operator's rules in the fake
/// rules file system, the files and the repository's words in the fixture's work tree. For the properties that need a real
/// run (written files, records, exit codes) and for checking <see cref="SimVault"/> against the real view.
/// </summary>
internal static class HarnessMachine
{
    public static void Plant(ScanFixture f, GenRun run)
    {
        foreach (var v in run.Vault)
        {
            switch (v.Kind)
            {
                case GenVaultKind.Current:
                    f.Machine.Ok(v.Value, "ingest", v.Name);
                    break;
                case GenVaultKind.Burned:
                    f.Machine.Ok(v.Value, "ingest", v.Name);
                    f.Machine.Ok("", "burn", v.Name, "generated");
                    break;
                case GenVaultKind.Previous:
                    f.Machine.Ok(v.Value, "ingest", v.Name);
                    f.Machine.Ok(v.Other, "ingest", "--rotate", v.Name);
                    break;
                case GenVaultKind.SetAside:
                    ExtractVaultTests.SetAsideOn(f, v.Name, aside: v.Value, current: v.Other);
                    break;
            }
        }
        if (run.Operator is { IsEmpty: false } rules)
            f.Rules.WithFile(rules.Json());
    }

    /// <summary>Writes the run's files (and the repository's words) into the fixture's work tree; returns the paths, relative.</summary>
    public static List<string> Write(ScanFixture f, GenRun run)
    {
        var paths = new List<string>();
        foreach (var file in run.Files)
        {
            if (paths.Contains(file.Name))
                continue;
            var path = Path.Combine(f.Root, file.Name.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllBytes(path, new UTF8Encoding(false).GetBytes(GenRender.Render(file).Text));
            paths.Add(file.Name);
        }
        if (run.RepositoryWords is { } words)
            f.Write(Path.Combine(".tswap", "detection.json"), "{\"key_words\": [" + string.Join(", ", words.Select(w => "\"" + w + "\"")) + "]}");
        return paths;
    }

    /// <summary>A vault value a planting can hold: ingest trims trailing white space and refuses an empty value.</summary>
    public static bool Plantable(string value) => value.Length > 0 && value == value.TrimEnd() && !value.Contains('\0');

    /// <summary>
    /// Runs <paramref name="check"/> on the real run's vault while one dry run has it open (taken through
    /// <see cref="ExtractScan.VaultForTests"/>; the view's keys are zeroed once the command ends). The check must not throw:
    /// the command would turn it into its internal error.
    /// </summary>
    public static void WithRealView(ScanFixture f, IReadOnlyList<string> paths, Action<IExtractVault> check)
    {
        var ran = false;
        ExtractScan.VaultForTests = v =>
        {
            ExtractScan.VaultForTests = null;
            ran = true;
            check(v);
        };
        try
        {
            f.Run(["--dry-run", "--json", .. paths]);
        }
        finally
        {
            ExtractScan.VaultForTests = null;
        }
        if (!ran)
            throw new InvalidOperationException("The scan never opened the vault.");
    }
}
