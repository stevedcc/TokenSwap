using TswapCore.Fields;
using TswapCore.Fingerprints;
using TswapCore.Keyring;

namespace TswapCore.Extract;

/// <summary>Brief B3a (#171), D2: how a scalar's value is already in the vault.</summary>
public enum VaultMatchKind { Current, Previous, SetAside }

/// <summary>A stored secret whose value equals a scalar's exactly. ToString prints the kind only.</summary>
public sealed record VaultMatch(string Name, VaultMatchKind Kind, bool Burned)
{
    public override string ToString() => $"VaultMatch({Kind}{(Burned ? ", burned" : "")})";
}

/// <summary>Brief B3a (#171), D2: what extract asks of the vault: metadata only, no value decrypted. ToString prints counts only.</summary>
public interface IExtractVault
{
    /// <summary>
    /// The stored secret whose value equals <paramref name="value"/> exactly: among FingerprintHits with Start 0,
    /// Length value.Length and Kind Plain, a current value before a previous one, then the ordinally first name. Null when none.
    /// </summary>
    VaultMatch? Find(string value);

    /// <summary>True when <paramref name="text"/> holds any variant of any stored value (any hit of FingerprintIndex.Scan).</summary>
    bool ContainsStored(string text);

    /// <summary>The live secrets' names (burned included, deleted excluded).</summary>
    IReadOnlySet<string> LiveNames { get; }

    /// <summary>A live secret's fields (VaultView.Fields), or null.</summary>
    FieldSet? Fields(string name);

    /// <summary>The record's write stamp as the view read it (the planning snapshot, D9); null for no live record.</summary>
    Stamp? WriteStamp(string name);

    /// <summary>The stored values' index, for FieldSecretCheck.</summary>
    FingerprintIndex Index { get; }

    /// <summary>The vault's matcher (FingerprintRedaction.Matcher's), for the elsewhere scan through B6's Matches.</summary>
    SecretMatcher Matcher { get; }

    /// <summary>
    /// Brief B3b (#171), D1: true when <paramref name="value"/> gives <paramref name="entry"/>'s <c>value_mac</c> under
    /// <c>K_attach</c>. A real run only: a view without the key throws InvalidOperationException.
    /// </summary>
    bool AttachMatches(AttachEntry entry, string value);
}

/// <summary>Brief B3a (#171), D2.</summary>
public static class ExtractVault
{
    /// <summary>No names, no values: T72b's scan-level tests run against it.</summary>
    public static IExtractVault Empty { get; } = new EmptyVault();

    /// <summary>
    /// D2's <see cref="IExtractVault.Find"/> over an index's hits of <paramref name="value"/>: Plain hits covering the whole
    /// value, current before previous before set aside, then the ordinally first name. <paramref name="burned"/> answers
    /// whether a secret's current value has an outstanding burn.
    /// </summary>
    public static VaultMatch? FindIn(FingerprintIndex index, string value, Func<string, bool> burned)
    {
        if (value.Length == 0)
            return null;
        var best = (Match: (VaultMatch?)null, Rank: int.MaxValue);
        foreach (var hit in index.Scan(value))
        {
            if (hit.Start != 0 || hit.Length != value.Length || hit.Kind is not VariantKind.Plain)
                continue;
            var setAside = hit.Name.EndsWith(SecretsDb.DiscardedSuffix, StringComparison.Ordinal);
            var name = setAside ? hit.Name[..^SecretsDb.DiscardedSuffix.Length] : hit.Name;
            var kind = setAside ? VaultMatchKind.SetAside : hit.IsPrevious ? VaultMatchKind.Previous : VaultMatchKind.Current;
            var rank = (int)kind;
            if (best.Match is { } b && (rank > best.Rank || (rank == best.Rank && string.CompareOrdinal(name, b.Name) >= 0)))
                continue;
            best = (new VaultMatch(name, kind, kind is not VaultMatchKind.SetAside && burned(name)), rank);
        }
        return best.Match;
    }

    private sealed class EmptyVault : IExtractVault
    {
        private static readonly FingerprintKeys Keys = FingerprintKeys.Derive(new byte[32]);

        public VaultMatch? Find(string value) => null;

        public bool ContainsStored(string text) => false;

        public IReadOnlySet<string> LiveNames { get; } = new HashSet<string>(StringComparer.Ordinal);

        public FieldSet? Fields(string name) => null;

        public Stamp? WriteStamp(string name) => null;

        public FingerprintIndex Index { get; } = FingerprintIndex.Build([], Keys);

        public SecretMatcher Matcher => field ??= new SecretMatcher(Index, new HashSet<string>(StringComparer.Ordinal));

        public bool AttachMatches(AttachEntry entry, string value) => false;

        public override string ToString() => "ExtractVault.Empty";
    }
}
