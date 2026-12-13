using System.Text;
using System.Text.Json;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5b (#557, #171), item 0: six synthetic charts holding every no-secret shape of #557's comments, exactly five
/// secrets and exactly three settings. A dry run over them converts the five, suggests the three, reports nothing else and
/// exits 0. Every secret is a unique marker; every V-shaped value is built in code. Items are located by file and line
/// (the run's N members may redact a key-path segment, e.g. <c>userPasswordKey: password</c> redacts <c>password</c>).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public class ChartShapesTests
{
    internal const string Mark1 = "B5B-MARK-1-postgres-admin";
    internal const string Mark2 = "B5B-MARK-2-grafana-db";
    internal const string Mark3 = "B5B-MARK-3-smtp-relay";

    /// <summary>A <c>ghp_</c> fixture: the prefix and 36 letters and digits, holding a marker.</summary>
    internal static readonly string Mark5 = "ghp_" + "B5BMARK5" + DetectionTests.Rest36[..28];

    /// <summary>
    /// A fixture PEM private key, its body from a fixed byte pattern holding a marker. The base64 of ASCII text holds a
    /// <c>/</c> only where a <c>?</c> (or DEL) is the third byte of a group, so it starts with an OpenSSL-style bag
    /// attribute whose friendly name ends in three <c>?</c>: its encoding then always holds a <c>/</c>.
    /// </summary>
    internal static string PrivateKeyPem(string label = "RSA PRIVATE KEY") => "Bag Attributes\n    friendlyName: b5b???\n" + PemBlock(label);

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
    internal static readonly string Mark4 = Convert.ToBase64String(Encoding.ASCII.GetBytes(PrivateKeyPem()));

    /// <summary>The base64 of a fixture CERTIFICATE PEM (kubeconfig's <c>client-certificate-data</c>); its encoding holds a <c>/</c>.</summary>
    internal static readonly string CertificateData = Convert.ToBase64String(Encoding.ASCII.GetBytes(PrivateKeyPem("CERTIFICATE")));

    internal static string[] Markers => [Mark1, Mark2, Mark3, Mark4, Mark5];

    internal static readonly string Postgresql =
        "## @section Global parameters\n" +
        "## @param global.imageRegistry Global Docker image registry\n" +
        "## @param auth.postgresPassword Password for the \"postgres\" admin user\n" +
        "## ref: https://github.com/bitnami/containers/tree/main/bitnami/postgresql#setting-the-root-password-on-first-run\n" +
        "global:\n" +
        "  imageRegistry: \"\"\n" +
        "  postgresql:\n" +
        "    auth:\n" +
        "      postgresPassword: \"\"\n" +
        "      existingSecret: \"\"\n" +
        "auth:\n" +
        "  enablePostgresUser: true\n" +
        "  postgresPassword: " + Mark1 + "\n" +
        "  username: \"\"\n" +
        "  password: \"\"\n" +
        "  replicationUsername: repl_user\n" +
        "  replicationPassword: \"\"\n" +
        "  existingSecret: \"\"\n" +
        "  secretKeys:\n" +
        "    adminPasswordKey: postgres-password\n" +
        "    userPasswordKey: password\n" +
        "    replicationPasswordKey: replication-password\n" +
        "  usePasswordFiles: false\n" +
        "architecture: standalone\n" +
        "## An example key, for the format only:\n" +
        "## -----BEGIN RSA PRIVATE KEY-----\n" +
        "## ...\n" +
        "## -----END RSA PRIVATE KEY-----\n" +
        "primary:\n" +
        "  authMethod: md5\n" +
        "  resourcesPreset: \"nano\"\n" +
        "  podSecurityContext:\n" +
        "    enabled: true\n" +
        "    fsGroup: 1001\n" +
        "    seccompProfile:\n" +
        "      type: RuntimeDefault\n" +
        "  containerSecurityContext:\n" +
        "    runAsNonRoot: true\n" +
        "    capabilities:\n" +
        "      drop: [\"ALL\"]\n" +
        "  service:\n" +
        "    type: ClusterIP\n" +
        "    externalTrafficPolicy: Cluster\n" +
        "  persistence:\n" +
        "    size: 8Gi\n" +
        "tls:\n" +
        "  enabled: false\n" +
        "  certificatesSecret: \"\"\n" +
        "  certFilename: \"\"\n";

    internal static readonly string Redis =
        "## @param auth.enabled Enable password authentication\n" +
        "auth:\n" +
        "  enabled: true\n" +
        "  sentinel: true\n" +
        "  password: \"\"\n" +
        "  existingSecret: \"\"\n" +
        "  existingSecretPasswordKey: redis-password\n" +
        "  usePasswordFiles: false\n" +
        "master:\n" +
        "  disableCommands:\n" +
        "    - FLUSHDB\n" +
        "    - FLUSHALL\n" +
        "  persistence:\n" +
        "    size: 8Gi\n" +
        "sentinel:\n" +
        "  masterSet: mymaster\n" +
        "  quorum: 2\n" +
        "sharding:\n" +
        "  mode: replicaset\n" +
        "  sharedVolume: data-volume\n" +
        "tls:\n" +
        "  authClients: true\n" +
        "  autoGenerated: false\n" +
        "  privateKeySecret: my-secret\n" +
        "  secret: ca-certs-secret\n" +
        "  secretType: kubernetes.io/tls\n" +
        "mq:\n" +
        "  auth: \"none\"\n" +
        "  auth_method: plain\n" +
        "  sslClientAuth: \"required\"\n" +
        "  cookieSecret: \"XXXXXXXXXXXXXXXX\"\n" +
        "  password: \"<REQUIRED>\"\n" +
        "  pass: changeme\n" +
        "pingdom:\n" +
        "  apiToken: \"YourPingdomApiToken\"\n" +
        "cass:\n" +
        "  numTokens: 256\n" +
        "  maxTokens: 4096\n";

    internal static readonly string Grafana =
        "adminUser: admin\n" +
        "adminPassword: \"\"\n" +
        "admin:\n" +
        "  existingSecret: \"\"\n" +
        "  userKey: admin-user\n" +
        "  passwordKey: admin-password\n" +
        "grafana.ini:\n" +
        "  database:\n" +
        "    type: postgres\n" +
        "    host: postgres.example.svc:5432\n" +
        "    password: " + Mark2 + "\n" +
        "  server:\n" +
        "    root_url: \"%(protocol)s://%(domain)s/\"\n" +
        "auth:\n" +
        "  generic_oauth:\n" +
        "    enabled: true\n" +
        "    client_id: grafana-client\n" +
        "    client_secret: \"\"\n" +
        "    scopes: openid profile email\n" +
        "    api_url: https://idp.example.com/userinfo\n" +
        "    token_url: https://idp.example.com/oauth2/token\n" +
        "cloud:\n" +
        "  hostedGrafanaIdSecretKey: grafana-id\n" +
        "  tlsSecret: web-tls\n" +
        "ingress:\n" +
        "  enabled: true\n" +
        "  path: /\n" +
        "  annotations:\n" +
        "    nginx.ingress.kubernetes.io/auth-url: \"https://auth.example.com/oauth2/auth\"\n";

    internal static readonly string KubePrometheusStack =
        "## ref: https://prometheus.io/docs/alerting/latest/configuration/\n" +
        "alertmanager:\n" +
        "  config:\n" +
        "    global:\n" +
        "      resolve_timeout: 5m\n" +
        "      smtp_smarthost: smtp.example.com:587\n" +
        "      smtp_from: alerts@example.com\n" +
        "      smtp_auth_password: " + Mark3 + "\n" +
        "      smtp_auth_port: 587\n" +
        "      smtp_require_tls: true\n" +
        "  alertmanagerSpec:\n" +
        "    logFormat: logfmt\n" +
        "    retention: 120h\n" +
        "prometheus:\n" +
        "  prometheusSpec:\n" +
        "    retentionSize: 10GB\n" +
        "    securityContext:\n" +
        "      runAsNonRoot: true\n" +
        "      seccompProfile:\n" +
        "        type: RuntimeDefault\n" +
        "prometheusOperator:\n" +
        "  admissionWebhooks:\n" +
        "    patch:\n" +
        "      enabled: true\n" +
        "      podAnnotations:\n" +
        "        helm.sh/hook: post-install, pre-upgrade\n" +
        "        helm.sh/hook-delete-policy: before-hook-creation\n" +
        "  containerSecurityContext:\n" +
        "    capabilities:\n" +
        "      drop:\n" +
        "        - ALL\n";

    internal static readonly string ArgoCd =
        "apiToken: " + Mark5 + "\n" +
        "metadata:\n" +
        "  labels:\n" +
        "    argocd.argoproj.io/secret-type: repository\n" +
        "  annotations:\n" +
        "    helm.sh/hook: post-install, pre-upgrade\n" +
        "configs:\n" +
        "  params:\n" +
        "    tokenProvider: vault\n" +
        "    secretPrefix: myapp\n" +
        "notifications:\n" +
        "  enabled: true\n" +
        "  logFormat: text\n" +
        "  logLevel: info\n" +
        "  existingSecret: my-secret\n" +
        "applicationSet:\n" +
        "  webhook:\n" +
        "    ingress:\n" +
        "      enabled: false\n" +
        "      path: /api/webhook\n" +
        "users:\n" +
        "  - name: admin\n" +
        "    user:\n" +
        "      client-certificate-data: " + CertificateData + "\n" +
        "      client-key-data: " + Mark4 + "\n";

    internal static readonly string Keycloak =
        "auth:\n" +
        "  adminUser: admin\n" +
        "  adminPassword: \"\"\n" +
        "  existingSecret: \"\"\n" +
        "  passwordSecretKey: \"\"\n" +
        "production: false\n" +
        "proxy: edge\n" +
        "httpRelativePath: /\n" +
        "tls:\n" +
        "  enabled: false\n" +
        "  keystorePassword: \"\"\n" +
        "  keyPasswordSecretKey: key-password\n" +
        "logging:\n" +
        "  output: default\n" +
        "  level: INFO\n" +
        "## Example values, none of them a secret:\n" +
        "examplePasswords:\n" +
        "  - \"XXXXXXXXXXXXXXXX\"\n" +
        "  - \"********\"\n" +
        "  - xxxx\n" +
        "  - \"----\"\n" +
        "  - \"....\"\n" +
        "  - \"####\"\n" +
        "  - \"????\"\n" +
        "  - \"<REQUIRED>\"\n" +
        "  - \"<your-token>\"\n" +
        "  - \"<API Key>\"\n" +
        "  - YourPingdomApiToken\n" +
        "  - yourApiKey\n" +
        "  - your-api-key\n" +
        "  - YOUR_API_KEY\n" +
        "  - your token here\n" +
        "  - changeme\n" +
        "  - CHANGE_ME\n" +
        "  - changeit\n" +
        "  - replaceme\n" +
        "  - todo\n" +
        "  - tbd\n" +
        "  - fixme\n" +
        "  - placeholder\n" +
        "  - redacted\n" +
        "  - notset\n" +
        "authModes:\n" +
        "  - none\n  - required\n  - optional\n  - disabled\n  - enabled\n  - plain\n" +
        "  - basic\n  - bearer\n  - digest\n  - oauth\n  - oauth2\n  - oidc\n  - ldap\n  - saml\n  - kerberos\n  - ntlm\n" +
        "  - jwt\n  - md5\n  - scram-sha-256\n  - scram-sha-1\n  - trust\n  - peer\n  - ident\n  - cert\n  - tls\n  - ssl\n" +
        "  - mtls\n  - anonymous\n" +
        "  - internal\n  - external\n  - default\n  - auto\n  - local\n  - any\n  - all\n";

    internal static readonly (string File, string Text)[] Charts =
    [
        ("postgresql.yaml", Postgresql), ("redis.yaml", Redis), ("grafana.yaml", Grafana),
        ("kube-prometheus-stack.yaml", KubePrometheusStack), ("argo-cd.yaml", ArgoCd), ("keycloak.yaml", Keycloak),
    ];

    /// <summary>The five converted secrets: file and the line of an anchor unique in that file.</summary>
    private static readonly (string File, string Anchor, string KeyPath)[] Secrets =
    [
        ("postgresql.yaml", "  postgresPassword: " + Mark1, "auth.postgresPassword"),
        ("grafana.yaml", "    password: " + Mark2, "grafana.ini.database.password"),
        ("kube-prometheus-stack.yaml", "      smtp_auth_password: " + Mark3, "alertmanager.config.global.smtp_auth_password"),
        ("argo-cd.yaml", "      client-key-data: " + Mark4, "users[0].user.client-key-data"),
        ("argo-cd.yaml", "apiToken: " + Mark5, "apiToken"),
    ];

    /// <summary>The three settings.</summary>
    private static readonly (string File, string Anchor, string KeyPath)[] SettingsExpected =
    [
        ("grafana.yaml", "    token_url: https://idp.example.com/oauth2/token", "auth.generic_oauth.token_url"),
        ("kube-prometheus-stack.yaml", "      smtp_auth_port: 587", "alertmanager.config.global.smtp_auth_port"),
        ("redis.yaml", "  secretType: kubernetes.io/tls", "tls.secretType"),
    ];

    private static int LineOf(string file, string anchor)
    {
        var lines = Charts.Single(c => c.File == file).Text.Split('\n');
        var at = Enumerable.Range(0, lines.Length).Where(i => lines[i] == anchor).ToList();
        Assert.True(at.Count == 1, $"the anchor of {file} is not unique");
        return at[0] + 1;
    }

    private static string Where(JsonElement e) => e.GetProperty("path").GetString() + ":" + e.GetProperty("line").GetInt32();

    /// <summary>An item's action, and its reason when it has one.</summary>
    private static string Action(JsonElement e) =>
        e.GetProperty("action").GetString() + (e.TryGetProperty("reason", out var r) && r.ValueKind is JsonValueKind.String ? ":" + r.GetString() : "");

    [Fact]
    public void TheFixtures_HoldWhatTheBriefNames()
    {
        Assert.True(Mark4.Contains('/'), "client-key-data's encoding holds no /");
        Assert.True(CertificateData.Contains('/'), "client-certificate-data's encoding holds no /");
        Assert.True(Mark5.Length == 40, "the ghp_ fixture is not 4 + 36 characters");
    }

    [Fact(Skip = "B5b: green after item 9")]
    public void TheCorpus_FiveSecretsThreeSettingsNothingElse()
    {
        using var f = new ScanFixture();
        foreach (var (file, chart) in Charts)
            f.Write(file, chart);
        var files = Charts.Select(c => c.File).ToArray();

        var run = f.Run(["--dry-run", "--json", .. files]);
        var text = f.Run(["--dry-run", .. files]);

        var report = JsonDocument.Parse(run.Out).RootElement;
        var items = ScanFixture.Items(report);
        var settings = report.GetProperty("possiblySettings").EnumerateArray().ToList();
        var expected = Secrets.Select(s => s.File + ":" + LineOf(s.File, s.Anchor)).OrderBy(x => x, StringComparer.Ordinal).ToList();
        var expectedSettings = SettingsExpected.Select(s => s.File + ":" + LineOf(s.File, s.Anchor)).OrderBy(x => x, StringComparer.Ordinal).ToList();
        var converted = items.Where(i => i.GetProperty("action").GetString() == "converted").Select(Where).OrderBy(x => x, StringComparer.Ordinal).ToList();
        var suggested = settings.Select(Where).OrderBy(x => x, StringComparer.Ordinal).ToList();

        // Counts and locations only (file, line, key path, action): never a value.
        var summary = string.Join("; ", items.GroupBy(Action).Select(g => $"{g.Key} {g.Count()}"))
            + $"; possiblySettings {settings.Count} [{string.Join(", ", settings.Select(s => s.GetProperty("keyPath").GetString()))}]"
            + $"; items [{string.Join(", ", items.Select(i => Where(i) + " " + Action(i)))}]; exit {run.Exit}";
        Assert.True(converted.SequenceEqual(expected), "converted: " + summary);
        Assert.True(items.Count == expected.Count, "other items: " + summary);
        Assert.True(suggested.SequenceEqual(expectedSettings), "settings: " + summary);
        Assert.True(run.Exit == 0, "exit: " + summary);
        Assert.True(text.Exit == 0, "text exit: " + summary);
        foreach (var marker in Markers)
        {
            ExtractVaultTests.NoValue(run, "corpus --json", marker);
            ExtractVaultTests.NoValue(text, "corpus text", marker);
        }
    }
}
