namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), items 3 and 4: the violations today's code shows outside a property's scope (or a rewrite's decided
/// differences) that no brief decided. Each is a named predicate that recognises that violation, so a larger corpus
/// doesn't fail again on the same known quirk, with the shrunk run it was found with as its example. They are not fixed
/// here: with the decided exceptions, they are B6c's decision list (#580).
/// </summary>
internal static class Undecided
{
    public static readonly IReadOnlyList<KnownCase> Quirks =
    [
        new("-v prints a file header for a file whose only lines are silenced values", 7,
            "brief B5g item 0's silenced lines (ExtractCommand.TextReport: a file with only silenced lines gets its header under -v)",
            (v, r) => v.Code is "text" && r.Outputs.ToDictionary(o => o.Label, o => o.Text) is var o
                && Properties.WithoutEmptyHeaders(Properties.WithoutExplanations(o[v.Where + " -v"])) == o[v.Where])
        {
            Tag = KnownTags.Quirk,
            Example = "webhook: ${ZQ9_VAR_1}   (a.yaml; with -v stdout starts \"a.yaml:\", without it has no header)",
        },
        new("a revived setting's short or numeric value, once the vault holds it, is held back as a repeat (listed, not converted)", 4,
            "brief B5g item 1's net (ExtractScan.IsHeldRepeat) meets brief B5b item 1's revival: the vault's F hit makes the setting a pure repeat",
            (v, _) => v.Code is "vault-took" && v.Judged is { RevivedBy: not null } && v.Before is { } before && before.StartsWith("Converted", StringComparison.Ordinal)
                && v.After is "LeftInPlace elsewhere" && v.Value is { } value && TswapCore.Extract.ShortValues.IsShortOrNumeric(value))
        {
            Tag = KnownTags.Quirk,
            Example = "zq9orevive:\n  token_port: 5432\npassword: zq9orevive   (vault + current \"5432\": token_port converted before, listed after)",
        },
    ];

    /// <summary>Item 4: differences across a rewrite that no decided rule explains, by the rewrite's name.</summary>
    public static readonly IReadOnlyList<RewriteQuirk> RewriteQuirks =
    [
    ];
}

/// <summary>Brief B6a (#580), item 4: an undecided difference across a rewrite, recognised by a predicate, with its shrunk run.</summary>
internal sealed record RewriteQuirk(string Name, string Rewrite, string Source, Func<Metamorphic.Pair, GenRun, GenRun, bool> Matches)
{
    public string Example { get; init; } = "";

    /// <summary>Always <see cref="KnownTags.Quirk"/>: a rewrite's decided differences are its rule labels, not entries here.</summary>
    public string Tag => KnownTags.Quirk;
}
