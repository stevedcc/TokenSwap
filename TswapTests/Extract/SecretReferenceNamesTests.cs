using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5f (#557), item C: references to secrets are not secrets. C.1: <c>class</c>, <c>selector</c>,
/// <c>namespace</c> and <c>template</c> are built-in last words (the built-in exclusion row: a K hit silent, a V hit
/// left in place <c>excluded-shape</c>, entropy suspicious). C.2: a key-in-a-Secret name under a last key ending in
/// <c>key</c> (after <c>key</c>, <c>id</c>, <c>keystore</c> or <c>truststore</c>, key-name-shaped; or file-name-shaped
/// under any <c>…key</c>). C.3: B5b's weak <c>…Secret</c> rule gains the last parts <c>pem</c> and <c>token</c>. C.2 and
/// C.3 are K-only silencers. Every row goes through the command, and no value appears in any output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class SecretReferenceNamesTests
{
    private static string Outcome(string key, string value, string? yamlValue = null) =>
        ChartNoiseRows.Outcome($"{key}: {yamlValue ?? value}\n", key, value);

    // ---------------------------------------------------------------- C.1, the built-in row

    [Theory]
    [InlineData("secretProviderClass", "collector-credentials", null)]
    [InlineData("secretFieldSelector", "type!=kubernetes.io/dockercfg,type!=kubernetes.io/service-account-token",
        "\"type!=kubernetes.io/dockercfg,type!=kubernetes.io/service-account-token\"")]
    [InlineData("secretNamespace", "loki", null)]
    [InlineData("secretTemplate", "my-template", null)]
    [InlineData("secretTemplate", "concourse/{{.Team}}/{{.Pipeline}}/{{.Secret}}", null)]
    [InlineData("secretNamespace", "{{ include \"loki.namespace\" . }}", "'{{ include \"loki.namespace\" . }}'")]
    public void C1_UnderAKindOfThingWord_GivesNoItem(string key, string value, string? yamlValue) =>
        Assert.Equal("none", Outcome(key, value, yamlValue));

    [Fact]
    public void C1_AVHit_IsLeftInPlace_ExcludedShape() =>
        Assert.Equal("left-in-place:excluded-shape", Outcome("secretNamespace", DetectionTests.Ghp));

    [Fact]
    public void C1_AnEntropyHit_StaysSuspicious() =>
        Assert.Equal("suspicious", Outcome("secretNamespace", "Zq8vR2mW7kT4pX9nB3sL6yH1"));

    // ---------------------------------------------------------------- C.2, key-in-a-Secret names

    [Theory]
    [InlineData("passwordsSecretKeystoreKey", "keystore-password", null)]
    [InlineData("accessKeyIdKey", "accessKeyId", null)]
    [InlineData("secretAccessKeyKey", "secretAccessKey", "\"secretAccessKey\"")]
    [InlineData("privateKeyKey", "tls.key", "\"tls.key\"")]
    [InlineData("truststorePasswordTruststoreKey", "truststore_password", null)]
    [InlineData("serviceAccountSecretKey", "credentials.json", "\"credentials.json\"")]
    [InlineData("secretKey", "thanos.yaml", null)]
    [InlineData("secretKeystoreKey", "orbit-maple-quartz-river", null)]
    public void C2_AKeyInASecretName_GivesNoItem(string key, string value, string? yamlValue) =>
        Assert.Equal("none", Outcome(key, value, yamlValue));

    [Theory]
    [InlineData("minioSecretKey", "minio-secret-123")]
    [InlineData("jwtSecretKey", "correct-horse-battery-staple")]
    [InlineData("dbSecretKey", "supersecret")]
    [InlineData("secretKey", "supersecret")]
    [InlineData("secretKey", "console123")]
    [InlineData("accessKey", "mattermostadmin")]
    [InlineData("secretKeystoreKey", "supersecret")]
    [InlineData("secretKey", "thanos.yaml.bak")]
    [InlineData("secretKey", "my secret.json")]
    public void C2_AnyOtherKeyValue_IsStillConverted(string key, string value) =>
        Assert.Equal("converted", Outcome(key, value, "\"" + value + "\""));

    [Fact]
    public void C2_AVHit_KeepsItsOutcome()
    {
        var akia = "AKIA" + new string('C', 16);
        Assert.Equal("converted", Outcome("accessKeyIdKey", akia));
        Assert.Equal("converted", Outcome("secretKey", DetectionTests.Ghp + ".json"));
    }

    // ---------------------------------------------------------------- C.3, …Secret keys

    [Theory]
    [InlineData("elasticsearchCertificateSecret", "elastic-certificate-pem", null)]
    [InlineData("adminTokenSecret", "admin-token", "\"admin-token\"")]
    public void C3_AWeakReference_GivesNoItem(string key, string value, string? yamlValue) =>
        Assert.Equal("none", Outcome(key, value, yamlValue));

    [Theory]
    [InlineData("clientSecret", "my-secret")]
    [InlineData("secret", "app-key")]
    [InlineData("secret", "admin-token")]
    [InlineData("clientSecret", "admin-token")]
    [InlineData("adminTokenSecret", "supertoken")]
    [InlineData("adminSecret", "my-password")]
    public void C3_StillConverted(string key, string value) => Assert.Equal("converted", Outcome(key, value));

    // ---------------------------------------------------------------- B5b's suggestions stay

    [Theory]
    [InlineData("token_type", "bearer")]
    [InlineData("secretType", "kubernetes.io/tls")]
    [InlineData("secretKind", "Opaque")]
    public void ASuggestion_StaysASuggestion(string key, string value) => Assert.Equal("setting", Outcome(key, value));
}
