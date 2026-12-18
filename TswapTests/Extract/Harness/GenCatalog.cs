using System.Text;
using TswapCore.Extract;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 1: the generator's templates. Key classes (the word classes today's rules distinguish), each a
/// list of word lists, written in camel, snake, kebab or joined lower case; parents; and value kinds, each made fresh with
/// a counter so two values differ unless the generator repeats one on purpose. A value that may be secret carries the
/// sentinel; values that can't (booleans, counts, durations, configuration words) don't, and are never checkable.
/// </summary>
internal static class GenCatalog
{
    /// <summary>The operator's key word, exclusion word and value prefix, and the repository's key word (all inert).</summary>
    public const string OperatorWord = "zqword";
    public const string OperatorExclude = "zqskip";
    public const string OperatorPrefix = "zqp_";
    public const string RepositoryWord = "zqrepo";
    public const string ExcludedFolder = "skipped";

    /// <summary>The HTTP header's built-in key word (the last of <see cref="KeyWords.BuiltInWords"/>), spelt as files spell it.</summary>
    private static readonly string Header = KeyWords.BuiltInWords[^1];

    public static readonly IReadOnlyList<(string Class, string[][] Keys)> KeyClasses =
    [
        ("secret", [["password"], ["passwd"], ["pwd"], ["pass"], ["passphrase"], ["passcode"], ["secret"], ["token"], ["apikey"], ["credential"],
            ["credentials"], ["dsn"], ["auth"], ["otp"], [Header], ["cvv"], ["db", "password"], ["admin", "token"], ["api", "token"]]),
        ("pair", [["api", "key"], ["access", "key"], ["secret", "key"], ["private", "key"], ["client", "secret"], ["connection", "string"],
            ["key", "data"], ["recovery", "codes"], ["backup", "code"]]),
        ("run-together", [["dbpassword"], ["minioaccesskey"], ["secretkeys"], ["githubtoken"], ["clientsecret"]]),
        ("quantity", [["token", "retries"], ["password", "rounds"], ["token", "expiration"], ["secret", "age"], ["token", "duration"],
            ["password", "iterations"], ["token", "seconds"]]),
        ("setting", [["token", "url"], ["auth", "host"], ["token", "port"], ["password", "timeout"], ["token", "type"], ["auth", "mode"],
            ["token", "enabled"], ["secret", "version"], ["token", "endpoint"], ["auth", "region"], ["token", "ttl"], ["auth", "scope"],
            ["token", "format"], ["auth", "issuer"]]),
        ("pin", [["pin"], ["pin", "code"], ["otp", "code"], ["pin", "timeout"], ["totp", "interval"]]),
        ("reference", [["password", "key"], ["token", "key"], ["id", "secret", "key"], ["secret"], ["access", "key", "id", "key"],
            ["private", "key", "key"], ["secret", "key"], ["keystore", "key"]]),
        ("built-in-last", [["password", "file"], ["token", "path"], ["existing", "secret"], ["auth", "method"], ["secret", "name"],
            ["token", "prefix"], ["password", "ref"], ["auth", "provider"], ["secret", "namespace"], ["token", "template"], ["auth", "role"],
            ["secret", "selector"], ["auth", "scheme"], ["token", "class"], ["existing"]]),
        ("capability", [["webhook"], ["callback", "url"], ["hook"], ["topic"], ["invite", "link"], ["presigned", "url"], ["signature"],
            ["capability"], ["notify", "url"], ["webhooks"], ["share"], ["key"], ["value"], ["data"], ["cred"]]),
        ("label", [["app"], ["token"], ["example.com/token"], ["tier"]]),
        ("none", [["name"], ["image"], ["replicas"], ["description"], ["note"], ["host"], ["region"], ["mode"], ["comment"], ["url"]]),
        ("operator", [[OperatorWord], ["db", OperatorWord], ["token", OperatorExclude], [OperatorExclude], [RepositoryWord], ["app", RepositoryWord]]),
    ];

    public static readonly string[] CaseStyles = ["camel", "snake", "kebab", "joined"];

    /// <summary>Parents a key may sit under (null: the document's root).</summary>
    public static readonly string?[] Parents = [null, "totp", "pin", "webhook", "configMap", "labels", "annotations", "metadata", "db", "notify"];

    public static string Key(string[] words, string caseStyle)
    {
        if (words.Length == 1 || words.Any(w => w.Contains('/')))
            return string.Join(caseStyle is "snake" ? "_" : caseStyle is "kebab" ? "-" : "", words);
        return caseStyle switch
        {
            "camel" => words[0] + string.Concat(words.Skip(1).Select(w => char.ToUpperInvariant(w[0]) + w[1..])),
            "snake" => string.Join("_", words),
            "kebab" => string.Join("-", words),
            _ => string.Concat(words),
        };
    }

    /// <summary>The value kinds, each with the styles it is written in (YAML first; JSON picks its own).</summary>
    public static readonly IReadOnlyList<string> ValueKinds =
    [
        "empty", "null", "bool", "bool-quoted", "number", "number-quoted", "leading-zero", "duration", "placeholder", "config-word",
        "template", "dollar-var", "vault-ref", "secret-ref", "key-name", "file-name", "setting-url", "setting-host", "setting-number",
        "setting-identifier", "k8s-type", "capability-url", "hook-url", "capability-host", "vendor-token", "jwt", "aws", "entropy",
        "human-password", "short", "all-digits", "operator-prefix", "control-char", "feff", "plain-text", "base64",
    ];

    public static readonly GenStyle[] YamlStyles = [GenStyle.Plain, GenStyle.Single, GenStyle.Double, GenStyle.Literal];

    private const string Alnum = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    public static string Random(Random r, int n, string alphabet = Alnum)
    {
        var b = new StringBuilder(n);
        for (var i = 0; i < n; i++)
            b.Append(alphabet[r.Next(alphabet.Length)]);
        return b.ToString();
    }

    /// <summary>A fresh value of <paramref name="kind"/>; <paramref name="n"/> makes it unique in its run.</summary>
    public static (string Text, GenStyle? Style, string? Tag) Value(string kind, int n, Random r) => kind switch
    {
        "empty" => ("", GenStyle.Double, null),
        "null" => (new[] { "null", "~", "Null" }[n % 3], GenStyle.Plain, null),
        "bool" => (new[] { "true", "false", "yes", "off", "y", "n" }[n % 6], GenStyle.Plain, null),
        "bool-quoted" => (new[] { "true", "False", "yes", "ON" }[n % 4], GenStyle.Double, null),
        "number" => ((3000 + n * 7).ToString(), GenStyle.Plain, null),
        "number-quoted" => ((4000 + n * 7).ToString(), GenStyle.Double, null),
        "leading-zero" => ("0" + (100 + n), GenStyle.Plain, null),
        "duration" => (new[] { "30s", "5 minutes", "1h30m", "2 hours and 10 minutes", "500ms" }[n % 5], null, null),
        "placeholder" => (new[] { "changeme", "xxxxxx", "<your-token>", "YOUR_TOKEN_HERE", "%PASSWORD%", "****", "TODO" }[n % 7], null, null),
        "config-word" => (new[] { "none", "bearer", "required", "disabled", "default", "tls" }[n % 6], null, null),
        "template" => (new[] { "{{ .Values.zq9" + Tag(n) + ".token }}", "{{ .Values.password }}", "{{- .Values.x -}}" }[n % 3], GenStyle.Double, null),
        "dollar-var" => ("${ZQ9" + Tag(n).ToUpperInvariant() + "_VAR}", GenStyle.Double, null),
        "vault-ref" => ("vault:secret/data/zq9" + Tag(n) + "#token", null, null),
        "secret-ref" => (new[] { "db-zqnine-secret", "my-app-tls", "app-creds", "zqnine" }[n % 4], null, null),
        "key-name" => (new[] { "accessKeyId", "tls.key", "client_secret_" + Letters(n), "id-key" }[n % 4], null, null),
        "file-name" => (new[] { "thanos.yaml", "server.pem", "zq9" + Tag(n) + ".json", "keystore.p12" }[n % 4], null, null),
        "setting-url" => ($"https://zq9{Tag(n)}.example.com/oauth/token", null, null),
        "setting-host" => ($"db-zq9{Tag(n)}.example.com", null, null),
        "setting-number" => ((5400 + n).ToString(), null, null),
        "setting-identifier" => (new[] { "hs256", "bearer", "jwt", "aes-256-gcm", "strict" }[n % 5], null, null),
        "k8s-type" => (new[] { "Opaque", "kubernetes.io/tls", "kubernetes.io/basic-auth" }[n % 3], null, null),
        "capability-url" => ($"https://hooks.slack.com/services/Zq9{Tag(n)}{Random(r, 1)}/B{n}/{Tail(r, 12, n)}", null, null),
        "hook-url" => ($"https://zq9{Tag(n)}.example.com/webhook/{Tail(r, 10, n)}", null, null),
        "capability-host" => ($"https://ntfy.sh/zq9{Tag(n)}topic", null, null),
        "vendor-token" => (new[] { "ghp_", "xoxb-", "glpat-", "sk_live_", "npm_" }[n % 5] + Sentinel.Mark + Tag(n) + Tail(r, 25, n), null, null),
        "jwt" => ("eyJ" + Sentinel.Mark + Tag(n) + Random(r, 7) + ".eyJ" + Random(r, 14) + "." + Tail(r, 16, n), null, null),
        "aws" => ("AKIA" + "ZQ9" + Tag(n).ToUpperInvariant() + Random(r, 8, "ABCDEFGHJKLMNPQRSTUVWXYZ234567"), null, null),
        "entropy" => (Sentinel.Mark + Tag(n) + Random(r, 7) + n + Tail(r, 10, n), null, null),
        "human-password" => ($"{Sentinel.Mark}{Tag(n)}-hunter!", null, null),
        "short" => (new[] { "abc" + n % 10, "pw" + n % 100, "x" + Letters(n) }[n % 3], null, null),
        "all-digits" => ((10 + n % 90).ToString(), null, null),
        "operator-prefix" => (OperatorPrefix + Sentinel.Mark + Tag(n) + Random(r, 5), null, null),
        "control-char" => (Sentinel.Mark + Tag(n) + "\tctl", null, null),
        "feff" => (Sentinel.Mark + Tag(n) + "\uFEFFbom", null, null),
        "plain-text" => ($"zq9{Tag(n)} note", null, null),
        "base64" => (Convert.ToBase64String(Encoding.UTF8.GetBytes(Sentinel.Mark + Tag(n) + "-b64")), null, null),
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    /// <summary>
    /// Five lower-case letters, a different five for every <paramref name="n"/> below 26^5 (a bijective scramble: n times a
    /// multiplier prime to 26, modulo 26^5). Written right after every sentinel, so an 8-character window holding the
    /// sentinel names one value of its run (final review: GLM I1, MiMo M1). Value <c>n</c>s are a run's counter; the
    /// companion, vault and added values take their own ranges (<see cref="CompanionTag"/>, <see cref="OtherTag"/>, <see cref="AddedTag"/>).
    /// </summary>
    public static string Tag(int n)
    {
        const int Space = 26 * 26 * 26 * 26 * 26;
        var x = (int)((n * 7_368_787L + 1_234_567L) % Space);
        var b = new char[5];
        for (var i = 4; i >= 0; i--, x /= 26)
            b[i] = (char)('a' + x % 26);
        return new string(b);
    }

    public const int CompanionTag = 1_000_000;

    public const int OtherTag = 2_000_000;

    public const int AddedTag = 3_000_000;

    /// <summary>Review R2-M2: the second tag's range, written after a second sentinel at the end of a long random tail.</summary>
    public const int TailTag = 4_000_000;

    /// <summary>
    /// <paramref name="length"/> random characters whose last 8 are a second sentinel and tag (<see cref="TailTag"/>), so a
    /// fragment of a long value's end is checked too. It draws the same random characters as before (the run's other values
    /// are unchanged) and drops the last 8.
    /// </summary>
    private static string Tail(Random r, int length, int n) => Random(r, length)[..(length - 8)] + Sentinel.Mark + Tag(TailTag + n);

    /// <summary>Letters only (so a counter never makes a value numeric): 0 is a, 1 b, ... 26 ba.</summary>
    public static string Letters(int n)
    {
        var b = new StringBuilder();
        do
        {
            b.Insert(0, (char)('a' + n % 26));
            n /= 26;
        }
        while (n > 0);
        return b.ToString();
    }

    /// <summary>Whether a kind's values are secret-like enough to repeat elsewhere in the run.</summary>
    public static bool Repeatable(string kind) => kind is not ("empty" or "null" or "bool" or "bool-quoted");
}
