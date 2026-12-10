using RedactingPty;

namespace TswapCli;

/// <summary>
/// Brief T77 (#528): <c>run</c>'s long plaintext forms as an <see cref="IStreamMatcher"/>, for the decoded views
/// (<see cref="RunOutputMatcher"/>): every ordinal occurrence of each form, anywhere, overlapping ones included (the
/// redactor merges them), labelled with the form's replacement. <see cref="PendingFrom"/> is the exact proper-prefix
/// rule RedactingPty's <c>StreamRedactor</c> applies to the same strings in the raw stream: it holds back only text that
/// could still become an occurrence.
/// </summary>
internal sealed class PlaintextFormsMatcher : IStreamMatcher
{
    private readonly (string Find, string Replace, int[] Table)[] _forms;

    public PlaintextFormsMatcher(IReadOnlyList<StreamReplacement> forms)
    {
        ArgumentNullException.ThrowIfNull(forms);
        _forms = [.. forms.Where(f => !string.IsNullOrEmpty(f.Find)).Select(f => (f.Find, f.Replace, PrefixTable(f.Find)))];
        MaxMatchLength = Math.Max(1, _forms.Select(f => f.Find.Length).DefaultIfEmpty(0).Max());
    }

    /// <summary>The longest form, at least 1.</summary>
    public int MaxMatchLength { get; }

    public void FindMatches(ReadOnlySpan<char> window, ICollection<StreamMatch> matches)
    {
        foreach (var (find, replace, _) in _forms)
        {
            for (var at = window.IndexOf(find, StringComparison.Ordinal); at >= 0;)
            {
                matches.Add(new StreamMatch(at, find.Length, replace));
                var next = window[(at + 1)..].IndexOf(find, StringComparison.Ordinal);
                at = next < 0 ? -1 : at + 1 + next;
            }
        }
    }

    /// <summary>The smallest index whose suffix of <paramref name="window"/> is a proper prefix of some form.</summary>
    public int PendingFrom(ReadOnlySpan<char> window)
    {
        var pending = window.Length;
        foreach (var (find, _, table) in _forms)
        {
            if (find.Length < 2)
                continue;
            var q = 0;
            for (var i = Math.Max(0, window.Length - (find.Length - 1)); i < window.Length; i++)
            {
                var c = window[i];
                while (q > 0 && find[q] != c) q = table[q - 1];
                if (find[q] == c) q++;
                if (q == find.Length) q = table[q - 1];
            }
            pending = Math.Min(pending, window.Length - q);
        }
        return pending;
    }

    private static int[] PrefixTable(string find)
    {
        var table = new int[find.Length];
        for (int i = 1, k = 0; i < find.Length; i++)
        {
            while (k > 0 && find[i] != find[k]) k = table[k - 1];
            if (find[i] == find[k]) k++;
            table[i] = k;
        }
        return table;
    }
}
