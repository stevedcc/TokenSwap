using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5f (#557), item E: a value that is one whole template action (<c>{{ … }}</c>, trims and a leading <c>$</c>
/// counted) whose body holds no quote character and starts with <c>.</c>, <c>$</c> or a letter is a K-only silencer. A
/// literal inside (a quoted string, a number), text around it, or a V, Kubernetes or other hit keeps today's outcome
/// (design: wrapping a payload in template syntax must not silence it). Every row goes through the command, and no value
/// appears in any output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class WholeActionTemplateTests
{
    [Theory]
    [InlineData("\"{{ .Values.pw | b64enc }}\"", "{{ .Values.pw | b64enc }}")]
    [InlineData("\"{{- .Values.pw -}}\"", "{{- .Values.pw -}}")]
    [InlineData("\"${{ .Values.pw | b64enc }}\"", "${{ .Values.pw | b64enc }}")]
    [InlineData("\"{{ include (print $.Template.BasePath) . | sha256sum }}\"", "{{ include (print $.Template.BasePath) . | sha256sum }}")]
    [InlineData("\" {{\t$pw }} \"", " {{\t$pw }} ")]
    public void AWholeAction_GivesNoItem(string yaml, string value) =>
        Assert.Equal("none", ChartNoiseRows.Outcome($"password: {yaml}\n", "password", value));

    /// <summary>The design's pinned rows (DetectionTests' NotExclusions_AreDetected) and the brief's literal rows.</summary>
    [Theory]
    [InlineData("\"${{ 'hunter2' }}\"", "hunter2")]
    [InlineData("\"${{ secrets.X || 'p4ss' }}\"", "p4ss")]
    [InlineData("'{{ \"hunter2\" }}'", "hunter2")]
    [InlineData("prefix-${{ secrets.X }}", "prefix-${{ secrets.X }}")]
    [InlineData("\"{{ 123456 }}\"", "123456")]
    [InlineData("'{{ printf \"%s\" .Values.pw }}'", "{{ printf \"%s\" .Values.pw }}")]
    [InlineData("'{{ printf `%s` .Values.pw }}'", "{{ printf `%s` .Values.pw }}")]
    [InlineData("\"{{ .Values.a }}{{ .Values.b }}\"", "{{ .Values.a }}{{ .Values.b }}")]
    [InlineData("\"{{ .Values.pw }}-x\"", "{{ .Values.pw }}-x")]
    [InlineData("\"{{ -1 }}\"", "{{ -1 }}")]
    public void NotAWholeActionWithoutLiterals_IsStillConverted(string yaml, string value) =>
        Assert.Equal("converted", ChartNoiseRows.Outcome($"password: {yaml}\n", "password", value));

    /// <summary>A V hit inside such an action keeps its outcome.</summary>
    [Fact]
    public void AVHit_InsideAnAction_IsStillConverted()
    {
        var value = "{{ .Values." + DetectionTests.Ghp + " | b64enc }}";
        Assert.Equal("converted", ChartNoiseRows.Outcome($"password: \"{value}\"\n", "password", value, DetectionTests.Ghp));
    }

    /// <summary>A Kubernetes Secret's <c>stringData</c> value (K and Kubernetes hits) is still stored.</summary>
    [Fact]
    public void AKubernetesSecret_StillStoresIt() =>
        Assert.Equal("converted", ChartNoiseRows.Outcome(
            "kind: Secret\nstringData:\n  password: \"{{ .Values.pw | b64enc }}\"\n", "stringData.password", "{{ .Values.pw | b64enc }}"));
}
