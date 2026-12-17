using System.Text;
using TswapCore;
using TswapCore.Extract;
using TswapCore.Fields;
using TswapCore.Fingerprints;
using TswapCore.Keyring;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 1: the fast path's vault. An <see cref="IExtractVault"/> over the run's planted values, built as
/// <c>ExtractVaultView</c> builds its own (the index from each value version's fingerprints: current as the name, previous as
/// the name with IsPrevious, a set-aside value as <c>name:discarded</c>; burned names from the burn), with no record store.
/// <see cref="GeneratorTests"/> checks it against the real view, member by member, on a sample of runs. Its planting
/// mirrors <see cref="HarnessMachine.Plant"/>'s: a set-aside secret also holds the merge's earlier value as previous, and a
/// burned one its value burned.
/// </summary>
internal sealed class SimVault : IExtractVault, IDisposable
{
    /// <summary>The value every set-aside planting writes first (ExtractVaultTests.SetAsideOn), then burns and rotates.</summary>
    public const string SetAsideFirst = "v0-marker-value";

    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    private readonly FingerprintKeys _keys;
    private readonly HashSet<string> _burned = new(StringComparer.Ordinal);
    private readonly HashSet<string> _live = new(StringComparer.Ordinal);
    private readonly HashSet<string> _folded = new(StringComparer.Ordinal);

    public SimVault(IEnumerable<GenVaultEntry> entries)
    {
        _keys = FingerprintKeys.Derive(Key);
        var sets = new List<(string Name, bool IsPrevious, FingerprintSet Set)>();
        FingerprintSet Set(string value) => Fingerprinter.Compute(Encoding.UTF8.GetBytes(value), _keys);
        foreach (var e in entries)
        {
            _live.Add(e.Name);
            switch (e.Kind)
            {
                case GenVaultKind.Current:
                    sets.Add((e.Name, false, Set(e.Value)));
                    break;
                case GenVaultKind.Burned:
                    sets.Add((e.Name, false, Set(e.Value)));
                    _burned.Add(e.Name);
                    break;
                case GenVaultKind.Previous:
                    sets.Add((e.Name, false, Set(e.Other)));
                    sets.Add((e.Name, true, Set(e.Value)));
                    break;
                case GenVaultKind.SetAside:
                    _folded.Add(e.Name);
                    sets.Add((e.Name, false, Set(e.Other)));
                    sets.Add((e.Name, true, Set(SetAsideFirst)));
                    sets.Add((e.Name + SecretsDb.DiscardedSuffix, false, Set(e.Value)));
                    break;
            }
        }
        Index = FingerprintIndex.Build(sets, _keys);
        Matcher = new SecretMatcher(Index, _burned);
        LiveNames = _live;
    }

    public VaultMatch? Find(string value) => ExtractVault.FindIn(Index, value, _burned.Contains);

    public bool ContainsStored(string text) => text.Length > 0 && Index.Scan(text).Count > 0;

    public IReadOnlySet<string> LiveNames { get; }

    /// <summary>
    /// As the real view: a live secret's fields (none planted: an empty set; the set-aside planting's fold writes
    /// <c>note=folded</c>), else null. Stamps and who are not simulated: the scan reads names and values only.
    /// </summary>
    public FieldSet? Fields(string name) =>
        !_live.Contains(name) ? null
        : _folded.Contains(name) ? new FieldSet(Stamp.Zero, [new FieldEntry("note", "folded", false, Stamp.Zero, new FieldWho("", null, false, false, null), [])])
        : new FieldSet(Stamp.Zero, []);

    /// <summary>The record's write stamp: only a real run's vault write compares it (never on the fast path).</summary>
    public Stamp? WriteStamp(string name) => _live.Contains(name) ? Stamp.Zero : null;

    public FingerprintIndex Index { get; }

    public SecretMatcher Matcher { get; }

    /// <summary>The generator writes no attach entry, so the scan never asks.</summary>
    public bool AttachMatches(AttachEntry entry, string value) => throw new InvalidOperationException("The generator writes no attach entry.");

    public void Dispose() => _keys.Dispose();

    public override string ToString() => $"SimVault({_live.Count} secrets)";
}
