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
    // Brief T80, item 3R: the forms with white space, without it (forms of white space only left out), for MayHold.
    private readonly string[] _stripped;

    public PlaintextFormsMatcher(IReadOnlyList<StreamReplacement> forms)
    {
        ArgumentNullException.ThrowIfNull(forms);
        _forms = [.. forms.Where(f => !string.IsNullOrEmpty(f.Find)).Select(f => (f.Find, f.Replace, PrefixTable(f.Find)))];
        MaxMatchLength = Math.Max(1, _forms.Select(f => f.Find.Length).DefaultIfEmpty(0).Max());
        _stripped = FingerprintStreamMatcher.StrippedForms(_forms.Select(f => f.Find));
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

    /// <summary>
    /// Brief T80 (#686), item 3R: whether a reading that changes only white space of a text may hold a form: one with white
    /// space whose text without it is in <paramref name="stripped"/> (the text without CR, LF, space and tab). One without
    /// white space can't come out of such a reading unless the raw text holds it.
    /// </summary>
    public bool MayHold(ReadOnlySpan<char> stripped)
    {
        foreach (var form in _stripped)
            if (stripped.IndexOf(form, StringComparison.Ordinal) >= 0)
                return true;
        return false;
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
