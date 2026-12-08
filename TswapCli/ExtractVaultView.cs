using TswapCore;
using TswapCore.Extract;
using TswapCore.Fields;
using TswapCore.Fingerprints;
using TswapCore.Keyring;

namespace TswapCli;

/// <summary>
/// Brief B3a (#171), D2: <see cref="IExtractVault"/> over the run's <see cref="VaultView"/> (metadata only), its
/// <see cref="FingerprintKeys"/> and the vault's <see cref="SecretMatcher"/> (D1.4). The index is the matcher's: the same
/// <see cref="VaultView.BuildIndex(FingerprintKeys, string?)"/> over the same metadata. Decrypts no value. The keys stay
/// the caller's: they must outlive this view's use. Brief B3b (#171), D1: so is the optional <see cref="AttachMacKey"/>, which
/// only a real run passes.
/// </summary>
internal sealed class ExtractVaultView : IExtractVault
{
    private readonly VaultView _view;
    private readonly Dictionary<string, RecordMetadata> _live;
    private readonly HashSet<string> _burned;
    private readonly AttachMacKey? _attachKey;

    public ExtractVaultView(VaultView view, FingerprintKeys keys, SecretMatcher matcher, AttachMacKey? attachKey = null)
    {
        _view = view;
        _attachKey = attachKey;
        var metadata = view.LoadAll(FormatTwoRecords.Skip);
        _live = metadata.Records.Where(r => r.Type != RecordType.Tombstone).ToDictionary(r => r.Name, StringComparer.Ordinal);
        _burned = metadata.Secrets.Where(s => s.BurnedAt is not null).Select(s => s.Name).ToHashSet(StringComparer.Ordinal);
        LiveNames = _live.Keys.ToHashSet(StringComparer.Ordinal);
        Index = view.BuildIndex(keys);
        Matcher = matcher;
    }

    public VaultMatch? Find(string value) => ExtractVault.FindIn(Index, value, _burned.Contains);

    public bool ContainsStored(string text) => text.Length > 0 && Index.Scan(text).Count > 0;

    public IReadOnlySet<string> LiveNames { get; }

    public FieldSet? Fields(string name) => _live.ContainsKey(name) ? _view.Fields(name) : null;

    public Stamp? WriteStamp(string name) => _live.TryGetValue(name, out var record) ? record.Write : null;

    public FingerprintIndex Index { get; }

    public SecretMatcher Matcher { get; }

    public bool AttachMatches(AttachEntry entry, string value) =>
        AttachMac.Matches(_attachKey ?? throw new InvalidOperationException("A dry run has no attach key."), entry, value);

    public override string ToString() => $"ExtractVaultView({_live.Count} secrets)";
}
