namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 1: greedy shrinking. While the run still fails, drop one thing at a time (a file, a document, a
/// map entry, a list item, a comment, a vault entry, a rule, the repository's words, the --convert choice or one of its
/// picks), and try reordering (files, a map's entries, the vault) once each when nothing more drops. "Shrunk" means no
/// single move keeps the failure, not the smallest possible run. At most <see cref="MaxChecks"/> checks.
/// </summary>
internal static class GenShrinker
{
    public const int MaxChecks = 1500;

    public static GenRun Shrink(GenRun run, Func<GenRun, bool> fails)
    {
        var current = run;
        var checks = 0;
        var reordered = new HashSet<int>();
        while (checks < MaxChecks)
        {
            var dropped = false;
            for (var t = 0; checks < MaxChecks; t++)
            {
                var candidate = current.Clone();
                if (!Drop(candidate, t))
                    break;
                checks++;
                if (!Safe(fails, candidate))
                    continue;
                current = candidate;
                dropped = true;
                t--;
            }
            if (dropped)
                continue;
            var moved = false;
            for (var t = 0; checks < MaxChecks; t++)
            {
                var candidate = current.Clone();
                if (!Reorder(candidate, t))
                    break;
                if (!reordered.Add(t))
                    continue;
                checks++;
                if (Safe(fails, candidate))
                {
                    current = candidate;
                    moved = true;
                    break;
                }
            }
            if (!moved)
                break;
        }
        return current;
    }

    private static bool Safe(Func<GenRun, bool> fails, GenRun run)
    {
        try
        {
            return fails(run);
        }
        catch (Exception)
        {
            // A move that breaks the run some other way is not the same failure.
            return false;
        }
    }

    /// <summary>Applies the <paramref name="t"/>-th removal to <paramref name="run"/>; false when there is none.</summary>
    internal static bool Drop(GenRun run, int t)
    {
        var moves = new List<Action>();
        if (run.Files.Count > 1)
            foreach (var f in run.Files)
                moves.Add(() => run.Files.Remove(f));
        foreach (var f in run.Files)
            if (f.Docs.Count > 1)
                foreach (var d in f.Docs)
                    moves.Add(() => f.Docs.Remove(d));
        foreach (var node in run.Files.SelectMany(f => f.Docs).SelectMany(d => GenRun.Nodes(d.Root)))
        {
            if (node is GenMap map)
                foreach (var e in map.Entries)
                {
                    moves.Add(() => map.Entries.Remove(e));
                    if (e.Comment is not null)
                        moves.Add(() => e.Comment = null);
                    if (e.Trailing is not null)
                        moves.Add(() => e.Trailing = null);
                    if (e.Value is GenMap or GenSeq && GenRun.Nodes(e.Value).OfType<GenScalar>().Any())
                        moves.Add(() => e.Value = Flatten(e.Value));
                }
            if (node is GenSeq seq && seq.Items.Count > 0)
                foreach (var item in seq.Items)
                    moves.Add(() => seq.Items.Remove(item));
        }
        foreach (var v in run.Vault)
            moves.Add(() => run.Vault.Remove(v));
        if (run.Operator is { } rules)
        {
            moves.Add(() => run.Operator = null);
            foreach (var list in new[] { rules.KeyWords, rules.ExcludeKeys, rules.ExcludePaths, rules.ValuePrefixes })
                foreach (var w in list)
                    moves.Add(() => list.Remove(w));
        }
        if (run.RepositoryWords is not null)
            moves.Add(() => run.RepositoryWords = null);
        if (run.Convert.Kind is not GenConvertKind.None)
        {
            moves.Add(() => run.Convert = new GenConvert());
            if (run.Convert.Picks.Count > 1)
                foreach (var p in run.Convert.Picks.ToList())
                    moves.Add(() => run.Convert.Picks.Remove(p));
            if (run.Convert.Scalars.Count > 1)
                foreach (var s in run.Convert.Scalars.ToList())
                    moves.Add(() => run.Convert.Scalars.Remove(s));
        }
        if (t >= moves.Count)
            return false;
        moves[t]();
        return true;
    }

    /// <summary>A collection replaced by its first scalar (or an empty map), so a nested value can shrink to a plain one.</summary>
    private static GenNode Flatten(GenNode node) =>
        GenRun.Nodes(node).OfType<GenScalar>().FirstOrDefault() is { } s ? s : new GenMap();

    /// <summary>Applies the <paramref name="t"/>-th reordering; false when there is none.</summary>
    internal static bool Reorder(GenRun run, int t)
    {
        var moves = new List<Action>();
        if (run.Files.Count > 1)
            moves.Add(() => run.Files.Reverse());
        if (run.Vault.Count > 1)
            moves.Add(() => run.Vault.Reverse());
        foreach (var map in run.Files.SelectMany(f => f.Docs).SelectMany(d => GenRun.Nodes(d.Root)).OfType<GenMap>())
            if (map.Entries.Count > 1)
                moves.Add(() => map.Entries.Reverse());
        if (t >= moves.Count)
            return false;
        moves[t]();
        return true;
    }
}
