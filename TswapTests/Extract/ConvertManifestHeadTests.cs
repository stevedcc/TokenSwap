using System.Text.Json;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B6c (#580), item 3 (row 8): <c>--convert</c> by full location refuses a value scalar at depth 1 that is the
/// <c>kind</c> of a document read as a Kubernetes Secret, or the <c>kind</c> or <c>apiVersion</c> of a document that has
/// both keys at depth 1: converting it would stop the next run reading the manifest (a Secret's data values converted
/// again under new names). Refused like a marker: exit 1, nothing written, the vault unchanged.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ConvertManifestHeadTests
{
    private const string Message =
        "--convert's value at position 1 names a Kubernetes manifest's kind or apiVersion, not a value to store. Nothing was changed.";

    private static string Loc(ScanFixture f, string file, string keyPart) => f.Root + "/" + file + "#" + keyPart;

    public static TheoryData<string, string, string> RefusedRows => new()
    {
        { "a Secret's kind, with apiVersion", "apiVersion: v1\nkind: Secret\ndata:\n  token: MTI=\n", "kind@1" },
        { "a Secret's kind, without apiVersion", "data:\n  token: MTI=\nkind: Secret\n", "kind@1" },
        { "a manifest's apiVersion", "apiVersion: v1\nkind: ConfigMap\ndata:\n  mode: fast\n", "apiVersion@1" },
        { "a manifest's kind", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n", "kind@1" },
        { "a Secret's kind, in JSON", "{\"apiVersion\": \"v1\", \"kind\": \"Secret\", \"data\": {\"token\": \"MTI=\"}}", "kind@1" },
        // The final review (GLM, MiMo): the other key may hold no scalar at all (an empty sequence or mapping); its key
        // scalar alone says the document has it.
        { "an apiVersion beside kind: []", "apiVersion: v1\nkind: []\n", "apiVersion@1" },
        { "an apiVersion beside kind: {}", "apiVersion: v1\nkind: {}\n", "apiVersion@1" },
        { "a kind beside apiVersion: {}", "kind: ConfigMap\napiVersion: {}\n", "kind@1" },
        { "an apiVersion beside \"kind\": [], in JSON", "{\"apiVersion\": \"v1\", \"kind\": []}", "apiVersion@1" },
        { "a kind beside \"apiVersion\": {}, in JSON", "{\"kind\": \"ConfigMap\", \"apiVersion\": {}}", "kind@1" },
    };

    [UnixTheory("full locations are POSIX paths")]
    [MemberData(nameof(RefusedRows))]
    public void AManifestsKindOrApiVersion_IsRefused(string row, string text, string keyPart)
    {
        using var f = new ScanFixture();
        var file = text.StartsWith('{') ? "a.json" : "a.yaml";
        f.Write(file, text);

        var err = ConvertTests.Refused(f, row, "--convert", Loc(f, file, keyPart), file).Err;

        Assert.True(err.Contains(Message, StringComparison.Ordinal), $"{row}: the message:\n{err}");
        Assert.True(ConvertTests.Refused(f, row + " (json)", "--json", "--convert", Loc(f, file, keyPart), file).Err.Contains(Message, StringComparison.Ordinal),
            row + " (json): the message");
    }

    /// <summary>In a later document, the location's document number names the manifest (its own keys, not the first's).</summary>
    [UnixFact("full locations are POSIX paths")]
    public void ASecretsKind_InTheSecondDocument_IsRefused()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "mode: fast\nkind: Plain\n---\napiVersion: v1\nkind: Secret\ndata:\n  token: MTI=\n");
        var err = ConvertTests.Refused(f, "second document", "--convert", Loc(f, "a.yaml", "kind@2"), "a.yaml").Err;
        Assert.True(err.Contains(Message, StringComparison.Ordinal), err);
    }

    public static TheoryData<string, string, string, string> ChosenRows => new()
    {
        { "kind: ConfigMap with no apiVersion", "kind: ConfigMap\nmode: fast\n", "kind@1", "kind" },
        { "a nested spec.kind", "apiVersion: v1\nkind: Deployment\nspec:\n  kind: Zqnested\n", "spec.kind@1", "spec.kind" },
        { "kind in the first document, apiVersion only in the second", "kind: Plain\n---\napiVersion: v1\nmode: fast\n", "kind@1", "kind" },
        { "apiVersion with no kind key", "apiVersion: v1\nmode: fast\n", "apiVersion@1", "apiVersion" },
        { "kind beside an empty mapping that isn't apiVersion", "kind: ConfigMap\nspec: {}\n", "kind@1", "kind" },
    };

    [UnixTheory("full locations are POSIX paths")]
    [MemberData(nameof(ChosenRows))]
    public void AnyOtherKind_IsChosen_AsToday(string row, string text, string keyPart, string keyPath)
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", text);
        var run = f.Run("--dry-run", "--json", "--convert", Loc(f, "a.yaml", keyPart), "a.yaml");
        Assert.True(run.Out.Length > 0, $"{row}: exit {run.Exit}, stderr {run.Err}");
        var item = ScanFixture.Items(JsonDocument.Parse(run.Out).RootElement).Single(i => i.GetProperty("keyPath").GetString() == keyPath);
        Assert.Equal("converted", item.GetProperty("action").GetString());
    }
}
