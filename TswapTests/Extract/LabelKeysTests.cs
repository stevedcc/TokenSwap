using System.Text.Json;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5b (#557, #171), item 4 (owner decision 2026-12-12 on MiMo r1 I5): a label entry, and an annotation entry whose
/// key is qualified (<c>a/b</c>), are not K-matched and get no C fallback; V, F, entropy, the Kubernetes data rule and C
/// triggers 1 to 3 still apply. An unqualified annotation key is judged as before.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class LabelKeysTests
{
    private const string Mark = "B5B-MARK-41-annotation";

    private static string Y(string yaml) => DetectionTests.Describe(DetectionTests.JudgeYaml(yaml));

    [Theory]
    [InlineData("metadata:\n  labels:\n    argocd.argoproj.io/secret-type: repository\n")]
    [InlineData("podLabels:\n  db-password: blue\n")]
    [InlineData("commonLabels:\n  token: web\n")]
    [InlineData("ingress:\n  annotations:\n    nginx.ingress.kubernetes.io/auth-url: \"https://auth.example.com/oauth2/auth\"\n")]
    [InlineData("metadata:\n  annotations:\n    helm.sh/hook: post-install\n")]
    [InlineData("metadata:\n  annotations:\n    vault.hashicorp.com/agent-inject-secret-db: database/creds/app\n")]
    public void Silent(string yaml) => Assert.True(Y(yaml) == "silent", $"{yaml}: {Y(yaml)}");

    [Theory]
    [InlineData("metadata:\n  annotations:\n    db-password: " + Mark + "\n")]
    [InlineData("metadata:\n  annotations:\n    /db-password: " + Mark + "\n")]
    [InlineData("metadata:\n  annotations:\n    db-password/: " + Mark + "\n")]
    [InlineData("annotations:\n  hook: https://hooks.slack.com/services/T/B/X\n")]
    [InlineData("metadata:\n  labels:\n    x.example/hook: https://hooks.slack.com/services/T/B/X\n")]
    [InlineData("metadata:\n  labelsets:\n    db-password: " + Mark + "\n")]
    public void Converted(string yaml) => Assert.True(Y(yaml) == "converted", $"{yaml}: {Y(yaml)}");

    [Fact]
    public void AVHit_UnderAnAnnotation_IsConverted() =>
        Assert.True(Y("metadata:\n  annotations:\n    note: " + DetectionTests.Ghp + "\n") == "converted", "not converted");

    [Fact]
    public void AVHit_UnderAQualifiedAnnotation_IsConverted() =>
        Assert.True(Y("metadata:\n  annotations:\n    x.example/token: " + DetectionTests.Ghp + "\n") == "converted", "not converted");

    /// <summary>
    /// The flow form (GLM r1 I1): before item 4 left in place (<c>flow</c>), exit 3; its key ends in no excluded or setting
    /// word, so only this item silences it.
    /// </summary>
    [Fact]
    public void AQualifiedAnnotation_InFlowForm_NoItem()
    {
        using var f = new ScanFixture();
        const string value = "database/creds/" + "b5b-mark-42";
        f.Write("a.yaml", "podAnnotations: {vault.hashicorp.com/agent-inject-secret-db: \"" + value + "\"}\n");
        var json = f.Run("--dry-run", "--json", "a.yaml");
        var text = f.Run("--dry-run", "a.yaml");
        foreach (var run in new[] { json, text })
            ExtractVaultTests.NoValue(run, "flow annotation", value);

        Assert.True(json.Exit == 0 && text.Exit == 0, $"exit {json.Exit}/{text.Exit}");
        Assert.Empty(ScanFixture.Items(JsonDocument.Parse(json.Out).RootElement));
    }
}
