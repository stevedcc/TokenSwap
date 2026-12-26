using System.Text;
using Xunit;

namespace SecretLocator.Tests;

/// <summary>
/// Brief B5b (#557, #171), item 6: a kubeconfig private key is caught. <c>key data</c> is a built-in K pair, and V has a
/// base64 PEM view for value scalars only (not comments, not keys): a private key in the decoded text is a V hit whose
/// match is the whole value, of kind <c>private-key</c>. Every PEM is built in code from a fixed byte pattern.
/// </summary>
public sealed class KubeconfigKeyTests
{
    private const string Mark = "B5B-MARK-61-client-key";

    /// <summary>
    /// A fixture PEM private key, its body from a fixed byte pattern holding a marker. The base64 of ASCII text holds a
    /// <c>/</c> only where a <c>?</c> (or DEL) is the third byte of a group, so it starts with an OpenSSL-style bag
    /// attribute whose friendly name ends in three <c>?</c>: its encoding then always holds a <c>/</c>.
    /// </summary>
    private static string PrivateKeyPem(string label = "RSA PRIVATE KEY") => "Bag Attributes\n    friendlyName: b5b???\n" + PemBlock(label);

    private static string PemBlock(string label)
    {
        var body = new byte[240];
        var mark = Encoding.ASCII.GetBytes("B5B-MARK-4-key");
        for (var i = 0; i < body.Length; i++)
            body[i] = i < mark.Length ? mark[i] : (byte)(i * 37 % 251);
        var encoded = Convert.ToBase64String(body);
        var lines = Enumerable.Range(0, (encoded.Length + 63) / 64).Select(i => encoded.Substring(i * 64, Math.Min(64, encoded.Length - i * 64)));
        return $"-----BEGIN {label}-----\n{string.Join("\n", lines)}\n-----END {label}-----\n";
    }

    /// <summary>The base64 of <see cref="PrivateKeyPem"/> (kubeconfig's <c>client-key-data</c>); its encoding holds a <c>/</c>.</summary>
    private static readonly string KeyData = Convert.ToBase64String(Encoding.ASCII.GetBytes(PrivateKeyPem()));

    /// <summary>The base64 of a fixture CERTIFICATE PEM (kubeconfig's <c>client-certificate-data</c>); its encoding holds a <c>/</c>.</summary>
    private static readonly string Certificate = Convert.ToBase64String(Encoding.ASCII.GetBytes(PrivateKeyPem("CERTIFICATE")));

    /// <summary>The base64 of 60 bytes of fixture text, its encoding holding a <c>/</c>.</summary>
    private static readonly string Text60 = Convert.ToBase64String(Encoding.ASCII.GetBytes("b5b fixture text, sixty bytes long: what? who?? and why?? ok."[..60]));

    private static Judgement J(string yaml) => DetectionTests.JudgeYaml(yaml);

    [Fact]
    public void TheFixtures_HoldASlash()
    {
        Assert.True(KeyData.Contains('/'), "the key's encoding holds no /");
        Assert.True(Certificate.Contains('/'), "the certificate's encoding holds no /");
        Assert.True(Text60.Contains('/'), "the text's encoding holds no /");
    }

    [Fact]
    public void AClientKeyData_IsConverted()
    {
        var j = J("client-key-data: " + KeyData + "\n");
        Assert.True(j.Action is ItemAction.Converted && j.Hits.HasFlag(RuleHits.V), j.ToString());
    }

    [Fact]
    public void TheSameValue_UnderBlob_IsAVHit()
    {
        var j = J("blob: " + KeyData + "\n");
        Assert.True(j.Action is ItemAction.Converted && j.Hits.HasFlag(RuleHits.V) && !j.Hits.HasFlag(RuleHits.K), j.ToString());
    }

    [Fact]
    public void TheUrlSafeEncoding_IsAVHitToo()
    {
        var urlSafe = KeyData.Replace('+', '-').Replace('/', '_').TrimEnd('=');
        var j = J("blob: " + urlSafe + "\n");
        Assert.True(j.Action is ItemAction.Converted && j.Hits.HasFlag(RuleHits.V), j.ToString());
    }

    [Fact]
    public void AClientKeyData_WithNoPem_IsConvertedByK()
    {
        var j = J("client-key-data: " + Mark + "\n");
        Assert.True(j.Action is ItemAction.Converted && j.Hits.HasFlag(RuleHits.K), j.ToString());
    }

    [Fact]
    public void ACertificate_IsSilent()
    {
        Assert.True(Certificate.Contains('/'), "the certificate's encoding holds no /");
        var j = J("client-certificate-data: " + Certificate + "\n");
        Assert.True(j.Action is ItemAction.None, j.ToString());
    }

    [Fact]
    public void FixtureText_IsSilent()
    {
        Assert.True(Text60.Contains('/'), "the text's encoding holds no /");
        var j = J("blob: " + Text60 + "\n");
        Assert.True(j.Action is ItemAction.None, j.ToString());
    }

    [Fact]
    public void MixedAlphabets_AreSilent()
    {
        // GLM final review I1: a key whose encoding holds '+' and '/' (each 3-byte group "???" encodes to "Pz8/", ">>>" to
        // "Pj4+"); one '+' becomes '-', so the value mixes the alphabets, and normalised it is the key: only the
        // mixed-alphabet refusal keeps it silent.
        var key = Convert.ToBase64String(Encoding.ASCII.GetBytes("-----BEGIN PRIVATE KEY-----\nab??????>>>>>>\n-----END PRIVATE KEY-----\n"));
        Assert.True(key.Contains('+') && key.Contains('/'), "the key's encoding doesn't hold both + and /");
        Assert.True(ValueShapes.IsBase64Pem(key), "the unmixed key is not the base64 view");
        var at = key.IndexOf('+');
        var mixed = key[..at] + "-" + key[(at + 1)..];
        Assert.True(mixed.Contains('/') && mixed.Contains('-'), "the fixture doesn't mix the alphabets");
        var normalised = Convert.FromBase64String(mixed.Replace('-', '+').Replace('_', '/'));
        var text = new UTF8Encoding(false, true).GetString(normalised);
        Assert.True(text.Contains("PRIVATE KEY", StringComparison.Ordinal), "the normalised fixture holds no private key");
        var j = J("blob: " + mixed + "\n");
        Assert.True(j.Action is ItemAction.None, j.ToString());
    }

    /// <summary>
    /// GLM final review I2: 40 characters of base64 count the padding: a 28-byte header (38 characters and <c>==</c>) and
    /// a 29-byte one (39 and <c>=</c>) are 40 characters each.
    /// </summary>
    [Theory]
    [InlineData("-----BEGIN PRIVATE KEY-----\n")]
    [InlineData("-----BEGIN PRIVATE KEY-----\r\n")]
    public void AFortyCharacterPaddedHeader_IsAVHit(string header)
    {
        var encoded = Convert.ToBase64String(Encoding.ASCII.GetBytes(header));
        Assert.True(encoded.Length == 40 && encoded.EndsWith('='), "the fixture is not 40 characters with padding");
        Assert.True(ValueShapes.IsBase64Pem(encoded), "not the base64 view");
        Assert.False(ValueShapes.IsBase64Pem(encoded[4..]), "under 40 characters, the base64 view");
    }

    [Fact]
    public void BadPadding_IsSilent()
    {
        var j = J("blob: " + KeyData.TrimEnd('=') + "=\n");
        Assert.True(KeyData.EndsWith("==", StringComparison.Ordinal) || !KeyData.EndsWith('='), "the fixture's padding changed");
        Assert.True(KeyData.TrimEnd('=').Length % 4 != 0 && j.Action is ItemAction.None, j.ToString());
    }

    [Fact]
    public void AComment_IsUnchanged()
    {
        var r = DetectionTests.ReadYaml("# " + KeyData + "\nk: v\n");
        var comment = Assert.Single(r.Comments);
        Assert.False(Detection.JudgeComment(comment, DetectionRules.BuiltIn).Suspicious, "the comment is suspicious");
    }

    [Fact]
    public void TheKind_IsPrivateKey() =>
        Assert.True(ValueShapes.BuiltInKind(KeyData) == "private-key", ValueShapes.BuiltInKind(KeyData) ?? "null");
}
