using System.Text;
using SecretLocator;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5b (#557, #171), item 6: a kubeconfig private key is caught. <c>key data</c> is a built-in K pair, and V has a
/// base64 PEM view for value scalars only (not comments, not keys): a private key in the decoded text is a V hit whose
/// match is the whole value, of kind <c>private-key</c>. Every PEM is built in code from a fixed byte pattern.
/// </summary>
public sealed class KubeconfigKeyTests
{
    private const string Mark = "B5B-MARK-61-client-key";

    private static readonly string KeyData = ChartShapesTests.Mark4;
    private static readonly string Certificate = ChartShapesTests.CertificateData;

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
        Assert.False(Detection.JudgeComment(comment, ExtractRules.BuiltIn).Suspicious, "the comment is suspicious");
    }

    [Fact]
    public void TheKind_IsPrivateKey() =>
        Assert.True(ValueShapes.BuiltInKind(KeyData) == "private-key", ValueShapes.BuiltInKind(KeyData) ?? "null");
}
