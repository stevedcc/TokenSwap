using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5b (#557, #171), item 2: references to Secrets and their keys are not stored. A K-only value under a strong
/// reference suffix (<c>adminPasswordKey</c>) or a weak one (<c>tlsSecret</c>) that is reference-shaped is silent
/// (<see cref="Judgement.Nothing"/>); the four new built-in last words silence a K-only hit; a Kubernetes Secret type
/// under a <c>type</c> or <c>kind</c> key is a setting. Any V, F, Kubernetes, C or entropy hit keeps today's outcome.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ReferenceTests
{
    private static Judgement Judge(string yaml) => DetectionTests.JudgeYaml(yaml);

    [Theory]
    [InlineData("adminPasswordKey: postgres-password")]
    [InlineData("userPasswordKey: password")]
    [InlineData("keyPasswordSecretKey: key-password")]
    [InlineData("hostedGrafanaIdSecretKey: grafana-id")]
    [InlineData("privateKeySecret: my-secret")]
    [InlineData("secret: ca-certs-secret")]
    [InlineData("tlsSecret: web-tls")]
    public void Silent(string yaml)
    {
        var j = Judge(yaml + "\n");
        Assert.True(j.Hits is RuleHits.None && j.Action is ItemAction.None, $"{yaml}: {j}");
    }

    /// <summary>
    /// The four new built-in last words: the built-in row silences the K hit, as for <c>name</c> and <c>ref</c>. Item 5:
    /// <c>md5</c> is a configuration word, silent before the row is reached, so the method row is <c>authMethod: scram-x</c>.
    /// </summary>
    [Fact]
    public void AuthMethodMd5_IsSilent() => Assert.True(Judge("authMethod: md5\n").Action is ItemAction.None, Judge("authMethod: md5\n").ToString());

    [Theory]
    [InlineData("authMethod: scram-x")]
    [InlineData("tokenProvider: vault")]
    [InlineData("secretPrefix: myapp")]
    [InlineData("passwordScheme: sha512-crypt")]
    public void Silent_ByTheBuiltInRow(string yaml)
    {
        var j = Judge(yaml + "\n");
        Assert.True(j.Row is TableRow.BuiltInExclusion && j.Cell is TableCell.Silent && j.Action is ItemAction.None, $"{yaml}: {j}");
    }

    [Theory]
    [InlineData("secretKey: minio-secret-123")]
    [InlineData("minioSecretKey: minio-secret-123")]
    [InlineData("jwtSecretKey: correct-horse-battery-staple")]
    [InlineData("adminPasswordKey: S3cr3t!x")]
    [InlineData("jwtSecret: mysupersecret")]
    [InlineData("secret: hunter2")]
    [InlineData("clientSecret: my-secret")]
    [InlineData("privateKeySecret: hunter2-secret")]
    [InlineData("secret: app-key")]
    [InlineData("adminSecret: my-pass")]
    [InlineData("password_url: Opaque")]
    public void Converted(string yaml)
    {
        var j = Judge(yaml + "\n");
        Assert.True(j.Action is ItemAction.Converted && j.Hits.HasFlag(RuleHits.K), $"{yaml}: {j}");
    }

    [Theory]
    [InlineData("secretType: kubernetes.io/tls")]
    [InlineData("secretType: kubernetes.io/service-account-token")]
    [InlineData("secretKind: Opaque")]
    public void AKubernetesSecretType_IsASetting(string yaml)
    {
        var j = Judge(yaml + "\n");
        Assert.True(j.Action is ItemAction.Setting && j.Hits is RuleHits.None, $"{yaml}: {j}");
    }

    [Fact]
    public void AVHit_KeepsItsOutcome_UnderAStrongSuffix()
    {
        var j = Judge("userPasswordKey: ghp_abcdefghijkl\n");
        Assert.True(j.Action is ItemAction.Converted && j.Hits.HasFlag(RuleHits.V), j.ToString());
    }

    [Fact]
    public void AVHit_UnderAMethodKey_IsLeftInPlace_ExcludedShape()
    {
        var j = Judge("authMethod: " + DetectionTests.Ghp + "\n");
        Assert.True(j.Action is ItemAction.LeftInPlace && j.Reason == ItemReasons.ExcludedShape && j.Row is TableRow.BuiltInExclusion,
            j.ToString());
    }

    [Theory]
    [InlineData("postgres-password", true)]
    [InlineData("a", true)]
    [InlineData("web.tls_2", true)]
    [InlineData("hunter2-secret", false)]
    [InlineData("S3cr3t!x", false)]
    [InlineData("Web-tls", false)]
    [InlineData("-web", false)]
    [InlineData("web-", false)]
    [InlineData("abcdefghijklmnopqrstuvwxy-tls", false)]
    [InlineData("abcdefghijklmnopqrstuvwx-tls", true)]
    public void IsReferenceShaped(string value, bool expected) =>
        Assert.True(Exclusions.IsReferenceShaped(value) == expected, value);

    // ---------------------------------------------------------------- the settings row, through the command

    private const string Mark = "B5B-MARK-21-tls-key";

    [Fact]
    public void AKubernetesSecretType_BesideASecret_IsSuggestedNotStored()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", $"tls:\n  password: {Mark}\n  secretType: kubernetes.io/tls\n");
        var json = f.Run("--dry-run", "--json", "a.yaml");
        var text = f.Run("--dry-run", "a.yaml");
        foreach (var run in new[] { json, text })
            ExtractVaultTests.NoValue(run, "kubernetes-type", Mark);

        var report = System.Text.Json.JsonDocument.Parse(json.Out).RootElement;
        var items = ScanFixture.Items(report);
        Assert.True(items.Count == 1 && items[0].GetProperty("line").GetInt32() == 2, "not one item, at the password");
        var setting = Assert.Single(report.GetProperty("possiblySettings").EnumerateArray());
        Assert.True(setting.GetProperty("shape").GetString() == "kubernetes-type", "shape");
        Assert.True(setting.GetProperty("keyPath").GetString() == "tls.secretType", "key path");
        Assert.True(text.Out.Contains("  a.yaml line 3: tls.secretType@1 (kubernetes-type)\n", StringComparison.Ordinal), "no setting line");
    }
}
