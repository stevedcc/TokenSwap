using SecretLocator;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Brief T72b (#171), Task 3: rule C (D5) and its columns in D6's table, under keys without a K word unless named.</summary>
public class CapabilityUrlTests
{
    private static string Y(string yaml, string? path = null, DetectionRules? rules = null) =>
        DetectionTests.Describe(DetectionTests.JudgeYaml(yaml, path, rules));

    private static DetectionRules Excluding(string word) =>
        ExtractRules.BuiltIn with { ExcludeKeys = new HashSet<string> { word } };

    [Fact]
    public void Triggers()
    {
        var alerts = DetectionTests.JudgeYaml("alerts_url: https://ntfy.sh/our-team-alerts-private\n");
        Assert.Equal("converted", DetectionTests.Describe(alerts));
        Assert.True(alerts.CapabilityUrlCause);
        Assert.Equal("converted", Y("notify_url: https://chat.internal/hooks/x\n"));
        Assert.Equal("converted", Y("webhook_url: https://chat.internal/incoming/x\n"));
        var command = DetectionTests.JudgeYaml("command:\n  - curl https://hooks.slack.com/services/T/B/X -d x\n");
        Assert.Equal("left:position", DetectionTests.Describe(command));
        Assert.False(command.CapabilityUrlCause);
    }

    [Theory]
    [InlineData("note: ntfy.sh/topic\n")]
    [InlineData("note: '`ntfy.sh/t`'\n")]
    [InlineData("note: ntfy。sh/t\n")]
    [InlineData("note: docs.ntfy.sh.\n")]
    [InlineData("note: ..ntfy.sh\n")]
    [InlineData("u: https://NTFY.SH./t\n")]
    [InlineData("u: https://hooks.slack.com.\n")]
    [InlineData("u: https://ntfy%2Esh/t\n")]
    [InlineData("u: https://ntfy．sh/t\n")]
    [InlineData("u: https://x.internal/%63atch\n")]
    [InlineData("u: https://x.internal/catch.php\n")]
    [InlineData("u: https://x.internal/hooks-v2\n")]
    [InlineData("u: https://x.internal/webhook.ashx\n")]
    [InlineData("u: https://x.internal/github-webhook\n")]
    [InlineData("u: https://x.internal/x-catch.php\n")]
    [InlineData("webhook: ntfy.internal/private-topic\n")]
    [InlineData("webhook_path: https://hooks.slack.com/x\n")]
    [InlineData("u: https://example.com/ntfy.sh/t\n")]
    public void Converted(string yaml)
    {
        var j = DetectionTests.JudgeYaml(yaml);
        Assert.Equal("converted", DetectionTests.Describe(j));
        Assert.True(j.CapabilityUrlCause);
    }

    [Fact]
    public void TheResidual_NoItem() =>
        Assert.Equal("silent", Y("alerts_url: https://notify.internal/our-team-alerts-private\n"));

    [Fact]
    public void Fallback_IsSuspicious()
    {
        Assert.Equal("suspicious", Y("topic: my-private-topic\n"));
        Assert.Equal("suspicious", Y("webhook_path: /services/T000/B000/XXX\n"));
    }

    /// <summary>
    /// Brief B5b (#557), item 3: the fallback looks at the last key's words (a fallback word, or one with an <c>s</c>
    /// added), or, under a capability ancestor, at a generic last word on a scalar with no K hit.
    /// </summary>
    [Theory]
    [InlineData("securityContext:\n  capabilities:\n    drop: [\"ALL\"]\n", "silent")]
    [InlineData("notifications:\n  logFormat: text\n", "silent")]
    [InlineData("sharding:\n  mode: replicaset\n", "silent")]
    [InlineData("webhook:\n  replicas: x2\n", "silent")]
    [InlineData("signing:\n  enabled: yes-please\n", "silent")]
    [InlineData("trigger: on_push\n", "silent")]
    [InlineData("value: plain-word\n", "silent")]
    [InlineData("helm.sh/hook: post-install, pre-upgrade\n", "silent")]
    [InlineData("notifications:\n  existingSecret: my-secret\n", "silent")]
    [InlineData("sharding:\n  privateKeySecret: my-secret\n", "silent")]
    [InlineData("topic: my-private-topic\n", "suspicious")]
    [InlineData("webhook_path: /services/T000/B000/XXX\n", "suspicious")]
    [InlineData("webhook_name: my-hook\n", "suspicious")]
    [InlineData("slackWebhook: T000B000XXXX\n", "suspicious")]
    [InlineData("invite_code: a1b2c3d4\n", "suspicious")]
    [InlineData("alerts:\n  topics:\n    - team-alerts-7f3a\n", "suspicious")]
    [InlineData("signing:\n  key: hunter2\n", "suspicious")]
    [InlineData("trigger:\n  value: hunter2\n", "suspicious")]
    [InlineData("callback:\n  data: hunter2\n", "suspicious")]
    public void Fallback_Narrowed(string yaml, string expected) => Assert.True(Y(yaml) == expected, $"{yaml}: {Y(yaml)}");

    [Fact]
    public void TypedValues_NoItem()
    {
        Assert.Equal("silent", Y("sign: true\n"));
        Assert.Equal("silent", Y("trigger: 12\n"));
    }

    [Fact]
    public void OperatorExclusions()
    {
        Assert.Equal("suspicious", Y("alerts: https://ntfy.sh/x\n", rules: Excluding("alerts")));
        Assert.Equal("suspicious", Y("alerts: https://x.internal/catch\n", rules: Excluding("alerts")));
        Assert.Equal("silent", Y("webhook: https://x.internal/y\n", rules: Excluding("webhook")));
        Assert.Equal("silent", Y("topic: plain\n", rules: Excluding("topic")));
    }

    [Fact]
    public void ValueExclusion_SilencesTheFallback() => Assert.Equal("silent", Y("webhook: ${HOOK}\n"));

    [Fact]
    public void KToo_NoCause()
    {
        var j = DetectionTests.JudgeYaml("token: https://ntfy.sh/x\n");
        Assert.Equal("converted", DetectionTests.Describe(j));
        Assert.False(j.CapabilityUrlCause);
    }

    [Fact]
    public void CBeatsVsExcludedShape() =>
        Assert.Equal("converted", Y($"existing_secret: https://hooks.slack.com/x {DetectionTests.Ghp}\n"));

    [Fact]
    public void Comment_ListedHost_IsSuspicious()
    {
        var r = DetectionTests.ReadYaml("# docs at https://docs.ntfy.sh/\nk: v\n");
        Assert.True(Detection.JudgeComment(Assert.Single(r.Comments), ExtractRules.BuiltIn).Suspicious);
    }
}
