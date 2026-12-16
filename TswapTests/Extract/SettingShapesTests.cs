using System.Globalization;
using System.Text.Json;
using TswapCore.Agent;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Brief T72b (#171), Task 7: settings beside a secret (D10), each beside <c>token: q9z</c> unless named.</summary>
[Collection(StaticSeamCollection.Name)]
public class SettingShapesTests
{
    /// <summary>
    /// Attach entries and rule lines name a file by its POSIX absolute real path (D9's grammar), and Windows reads no
    /// operator file at all: on a Windows host there is no path an entry could name, whatever the platform seam says.
    /// </summary>
    private const string AttachIsUnix = "attach entries and rule lines name POSIX real paths; Windows has no operator file (D9)";

    private const string Mac = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// <summary>The possiblySettings records of a scan of <paramref name="yaml"/> (with the item at line 2 checked stored).</summary>
    private static List<JsonElement> Settings(ScanFixture f, string yaml, string file = "s.yaml")
    {
        f.Write(file, yaml);
        return f.Json(file).GetProperty("possiblySettings").EnumerateArray().ToList();
    }

    private static string? Suggested(string row, string beside = "token: q9z\n")
    {
        using var f = new ScanFixture();
        var settings = Settings(f, beside + row + "\n");
        var items = ScanFixture.Items(f.Json("s.yaml"));
        var line = beside.Count(c => c == '\n') + 1;
        // Brief B5b (#557), item 1: a suggested row is a setting, not stored (no item), and names the secret beside it;
        // any other row is converted.
        if (settings.Count == 0)
            Assert.Contains(items, i => i.GetProperty("line").GetInt32() == line && i.GetProperty("action").GetString() == "converted");
        else
        {
            Assert.DoesNotContain(items, i => i.GetProperty("line").GetInt32() == line);
            Assert.True(settings.Single().GetProperty("name").GetString() == items.Single(i => i.GetProperty("line").GetInt32() == 1)
                .GetProperty("name").GetString(), "the suggestion doesn't name the secret beside it");
        }
        return settings.Count == 0 ? null : settings.Single().GetProperty("shape").GetString();
    }

    public static TheoryData<string, string?> WorkedExamples() => new()
    {
        { "token_url: https://auth.example.com/oauth/token", "url" },
        { "token_url: https://auth.example.com/.well-known/openid-configuration", "url" },
        { "token_url: https://kc.example.com/realms/master/protocol/openid-connect/token", "url" },
        { "token_url: https://github.com/login/oauth/access_token", "url" },
        { "token_url: https://oauth2.googleapis.com/token", "url" },
        { "token_url: https://login.microsoftonline.com/common/oauth2/v2.0/token", "url" },
        { "token_url: https://tenant.auth0.com/oauth/token", "url" },
        { "token_url: https://login.microsoftonline.com/3f2a9c1e-7b4d-4e8f-9a6b-1c2d3e4f5a6b/oauth2/v2.0/token", null },
        { "token_url: https://auth.example.com/Ab3dEf6hIj9k/../oauth/token", null },
        { "token_url: https://auth.example.com/token?scope=x", null },
        { "auth_host: strong", null },
        { "token_host: auth.example.com.", null },
        { "password_policy: strong", null },
        { "password_length: 12", "number" },
        { "password_length: 246813", null },
        { "token_type: bearer", "identifier" },
        { "auth_host: 10.0.0.1", "host" },
        { "auth_host: 127.1", null },
        { "auth_host: 10.1", null },
        { "auth_host: 127.0.1", null },
        // Brief B3a (controller ruling 2026-12-07, input only): quoted, so the item still converts; plain, this number-shaped
        // str/str value is style-not-exact under B3a's trial fill (ExtractPlanTests.NumberShapedStr pins that).
        { "auth_host: \"0x7f.1\"", null },
    };

    [Theory]
    [MemberData(nameof(WorkedExamples))]
    public void WorkedExamples_AndTheIPv4Fix(string row, string? shape) => Assert.Equal(shape, Suggested(row));

    [Theory]
    [InlineData("token_url: https://a.example/x/./y")]
    [InlineData("token_url: https://a.example/x/%2e%2e/y")]
    [InlineData("auth_host: auth.example.com/x")]
    [InlineData("token_host: NTFY.SH")]
    [InlineData("token_host: xn--bcher-kva.example")]
    [InlineData("token_host: ' auth.example.com'")]
    [InlineData("token_url: https://a.example/AbCdEfGh/IjKlMnOp")]
    [InlineData("token_url: https://example.com/api/my-trigger")]
    public void ShapeNearMisses_AreNotSuggested(string row)
    {
        using var f = new ScanFixture();
        Assert.Empty(Settings(f, "token: q9z\n" + row + "\n"));
    }

    [Fact]
    public void ATypedBoolean_IsSilent()
    {
        using var f = new ScanFixture();
        Assert.Empty(Settings(f, "token: q9z\ntoken_enabled: true\n"));
        Assert.DoesNotContain(ScanFixture.Items(f.Json("s.yaml")), i => i.GetProperty("line").GetInt32() == 2);
    }

    [Fact]
    public void ACapabilityHit_RefusesAPassingShape()
    {
        using var f = new ScanFixture();
        Assert.Empty(Settings(f, "token: q9z\ntoken_url: https://example.com/ntfy.sh/t\n"));
    }

    [Theory]
    [InlineData("token_url: ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ")]
    [InlineData("token_type: aB3dE6gH9jK2mN5pQ8rSxY")]
    [InlineData("token_type: abcdefghijABCDEFGHIJ12")]
    [InlineData("existing_token_url: https://auth.example.com")]
    [InlineData("pin_length: 6")]
    [InlineData("otp_interval: 30")]
    [InlineData("token_webhooks_url: https://auth.example.com")]
    [InlineData("token_shared_url: https://auth.example.com")]
    [InlineData("notifications:\n  token_url: https://auth.example.com")]
    [InlineData("token_url: https://q9z.example.com")]
    [InlineData("token_type: q9z")]
    public void EachNeverSuggestCause(string row)
    {
        using var f = new ScanFixture();
        Assert.Empty(Settings(f, "token: q9z\n" + row + "\n"));
    }

    [Fact]
    public void UnderAKubernetesData_NeverSuggested()
    {
        using var f = new ScanFixture();
        Assert.Empty(Settings(f, "kind: Secret\ndata:\n  token: cQ==\n  token_length: MTI=\n"));
    }

    [Fact]
    public void ARedactedParentSegment_NeverSuggested()
    {
        using var f = new ScanFixture();
        // Brief B5g (#557), item 1: the path holds a short stored value (auth), which no longer revives the setting; it is
        // suggested with the never-suggest note (no rule).
        var settings = Settings(f, "password: auth\nauth:\n  token: q9z\n  token_url: https://a.example\n");
        Assert.Equal("[key].token_url", settings.Single().GetProperty("keyPath").GetString());
        Assert.Equal(JsonValueKind.Null, settings.Single().GetProperty("rule").ValueKind);
    }

    [Fact]
    public void TheIssuerAndTheUrl()
    {
        using var f = new ScanFixture();
        var settings = Settings(f, "token: q9z\ntoken_url: https://auth.example.com/oauth/token\ntoken_issuer: https://auth.example.com\n");
        // Brief B5b (#557), item 1: token_issuer is no longer stored, so token_url no longer holds a stored value.
        Assert.Equal(["token_url", "token_issuer"], settings.Select(s => s.GetProperty("keyPath").GetString()));
    }

    /// <summary>
    /// Changed by brief B5b (#557), item 1: neither <c>12</c> is stored (both are settings), so neither gets rule F from the
    /// other; both are suggested, each beside the one secret, <c>token</c>.
    /// </summary>
    [Fact]
    public void TwoSettingsBothTwelve_BothSuggested()
    {
        using var f = new ScanFixture();
        var settings = Settings(f, "token: q9z\ntoken_length: 12\npassword_length: 12\n");
        Assert.Equal(["token_length", "password_length"], settings.Select(s => s.GetProperty("keyPath").GetString()));
        Assert.All(settings, s => Assert.Equal("s-token", s.GetProperty("name").GetString()));
    }

    [Fact]
    public void AFallbackSuspiciousValue_IsNeverSuggested()
    {
        using var f = new ScanFixture();
        Assert.Empty(Settings(f, "token: q9z\ntopic: my-private-topic\ntoken_url: https://auth.example.com/my-private-topic\n"));
    }

    // ---------------------------------------------------------------- candidates and targets

    [Fact]
    public void Targets()
    {
        using var f = new ScanFixture();
        // Brief B5b (#557), item 1: every setting is suggested; one with no target gets the no-target note.
        static void NoTarget(List<JsonElement> settings, int count)
        {
            Assert.Equal(count, settings.Count);
            Assert.All(settings, s => Assert.Equal("(no secret beside it to attach to)", s.GetProperty("ruleNote").GetString()));
            Assert.All(settings, s => Assert.Equal(JsonValueKind.Null, s.GetProperty("name").ValueKind));
        }
        NoTarget(Settings(f, "token_url: https://a.example\ntoken_type: bearer\n"), 2);
        NoTarget(Settings(f, "token: q9z\n---\ntoken_url: https://a.example\n"), 1);
        Assert.Single(Settings(f, "token: \"\"  # tswap: api-token\ntoken_url: https://a.example\n"));
        NoTarget(Settings(f, "token: \"\"  # tswap: x:previous\ntoken_url: https://a.example\n"), 1);
    }

    [UnixFact(AttachIsUnix)]
    public void TheStem_PicksItsTargets()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile($$"""
            {"attach_settings": [{"id": "0123456789abcdef", "location": "{{f.Root}}/s.yaml#db_token_url@1", "value_mac": "{{Mac}}"}]}
            """);
        f.Write("s.yaml", "db_token: q9z\ncache_token: q8y\ndb_token_url: https://a.example\n");
        var items = ScanFixture.Items(f.Json("s.yaml")).Where(i => i.GetProperty("action").GetString() == "would-attach").ToList();
        Assert.Equal(["s-db_token"], items.Select(i => i.GetProperty("name").GetString()));
        f.Write("t.yaml", "alpha_token: q9z\nbeta_token: q8y\ndb_token_url: https://a.example\n");
        Assert.Single(f.Json("t.yaml").GetProperty("possiblySettings").EnumerateArray());
    }

    // ---------------------------------------------------------------- the rule line

    [Fact]
    public void ThePossiblySettingsLine_ForAPathWithAQuote()
    {
        // GLM r3 M-1: the host-independent half (the rule line below needs a POSIX path).
        using var f = new ScanFixture();
        f.Write("it's/s.yaml", "token: q9z\ntoken_url: https://a.example\n");
        var (_, stdout, _) = f.Run("--dry-run", "it's/s.yaml");
        // Brief B5b (#557), item 1: a setting line names no secret.
        Assert.Contains("  it's/s.yaml line 2: token_url@1 (url)", stdout);
    }

    [UnixFact(AttachIsUnix)]
    public void TheRuleLine_QuotesAPathWithAQuote()
    {
        using var f = new ScanFixture();
        f.Write("it's/s.yaml", "token: q9z\ntoken_url: https://a.example\n");
        var (_, stdout, _) = f.Run("--dry-run", "it's/s.yaml");
        Assert.Contains($"    sudo tswap extract rule add attach-setting '{f.Root}/it'\\''s/s.yaml#token_url@1'", stdout);
    }

    [Fact]
    public void TheRuleLine_Replacements()
    {
        using var f = new ScanFixture { Calls = FakeNamespaceCalls.ForeignUser() };
        var unverified = Settings(f, "token: q9z\ntoken_url: https://a.example\n").Single();
        Assert.Equal(JsonValueKind.Null, unverified.GetProperty("rule").ValueKind);
        Assert.Equal($"(operator rules aren't applied here: {NamespaceProbe.UserReason})", unverified.GetProperty("ruleNote").GetString());
        f.Calls = FakeNamespaceCalls.Proved();
        f.Platform = ProcessHardening.Platform.MacOs;
        Assert.Equal("(attach entries can't be made on macOS: rule add attach-setting needs Linux)",
            Settings(f, "token: q9z\ntoken_url: https://a.example\n").Single().GetProperty("ruleNote").GetString());
        f.Platform = ProcessHardening.Platform.Linux;
        var hash = Settings(f, "token: q9z\ntoken_url: https://a.example\n", "h#.yaml").Single();
        Assert.Equal("(no rule can be printed for this location)", hash.GetProperty("ruleNote").GetString());
        // Two causes at once give the first: unverified on macOS is the not-applied note.
        f.Platform = ProcessHardening.Platform.Windows;
        Assert.StartsWith("(operator rules aren't applied here:", Settings(f, "token: q9z\ntoken_url: https://a.example\n").Single()
            .GetProperty("ruleNote").GetString());
    }

    // ---------------------------------------------------------------- entries

    private static string EntryFile(string location) =>
        $$"""{"attach_settings": [{"id": "0123456789abcdef", "location": "{{location}}", "value_mac": "{{Mac}}"}]}""";

    [UnixFact(AttachIsUnix)]
    public void AnEntry_AtASuggestedLocation_WouldAttach()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile(EntryFile($"{f.Root}/s.yaml#token_url@1"));
        f.Write("s.yaml", "token: q9z\ntoken_url: https://a.example\n");
        var items = ScanFixture.Items(f.Json("s.yaml"));
        var attach = items.Single(i => i.GetProperty("action").GetString() == "would-attach");
        Assert.Equal(("token_url", "s-token"), (attach.GetProperty("field").GetString(), attach.GetProperty("name").GetString()));
        var (_, stdout, _) = f.Run("--dry-run", "s.yaml");
        Assert.Contains("      would attach (if the value is the one typed at rule add) to s-token as field token_url", stdout);
        Assert.DoesNotContain("attached", stdout.Replace("would attach", ""));
        // Brief B5b (#557), item 1: token_url is a setting, in no count; only token is converted.
        Assert.Equal(1, f.Json("s.yaml").GetProperty("summary").GetProperty("converted").GetInt32());
    }

    [UnixTheory(AttachIsUnix)]
    [InlineData("token: q9z\ntoken_url: https://a.example\n", "#nothing@1", "not-in-file")]
    [InlineData("token: q9z\nnote: https://a.example\n", "#note@1", "not-a-setting-key")]
    [InlineData("token: q9z\nexisting_token_url: https://a.example\n", "#existing_token_url@1", "not-a-setting-key")]
    [InlineData("token: q9z\ntoken_url: ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ\n", "#token_url@1", "never-suggest")]
    [InlineData("token: q9z\npassword_policy: strong\n", "#password_policy@1", "no-shape")]
    [InlineData("token_url: https://a.example\n", "#token_url@1", "no-target")]
    public void EachAttachRefusedReason(string yaml, string keyPart, string reason)
    {
        using var f = new ScanFixture();
        f.Rules.WithFile(EntryFile($"{f.Root}/s.yaml{keyPart}"));
        f.Write("s.yaml", yaml);
        var note = f.Json("s.yaml").GetProperty("notes").EnumerateArray().Single();
        Assert.Equal(("attach-refused", reason), (note.GetProperty("code").GetString(), note.GetProperty("reason").GetString()));
        Assert.Equal(reason == "not-in-file", !note.TryGetProperty("line", out _));
        var (_, stdout, _) = f.Run("--dry-run", "s.yaml");
        Assert.Contains("the attach rule for this location does nothing (", stdout);
    }

    [UnixFact(AttachIsUnix)]
    public void Entries_ForAnotherFile_ACopy_OrALink_DoNothing()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile(EntryFile($"{f.Root}/other.yaml#token_url@1"));
        f.Write("s.yaml", "token: q9z\ntoken_url: https://a.example\n");
        f.Write("other.yaml", "k: v\n");
        File.CreateSymbolicLink(Path.Combine(f.Root, "link.yaml"), Path.Combine(f.Root, "s.yaml"));
        var report = f.Json("s.yaml", "link.yaml");
        Assert.Empty(report.GetProperty("notes").EnumerateArray());
        Assert.DoesNotContain(ScanFixture.Items(report), i => i.GetProperty("action").GetString() == "would-attach");
    }

    [Fact]
    public void Entries_WithTheFileNotApplied_DoNothing()
    {
        using var f = new ScanFixture { Calls = FakeNamespaceCalls.ForeignUser() };
        f.Rules.WithFile(EntryFile("/x/s.yaml#token_url@1"));
        f.Write("s.yaml", "token: q9z\ntoken_url: https://a.example\n");
        var report = f.Json("s.yaml");
        Assert.Single(report.GetProperty("possiblySettings").EnumerateArray());
        Assert.DoesNotContain(ScanFixture.Items(report), i => i.GetProperty("action").GetString() == "would-attach");
    }

    [UnixFact(AttachIsUnix)]
    public void AnEntryForAHelmTemplate_GivesNoNote()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile(EntryFile($"{f.Root}/t.tpl#token_url@1"));
        f.Write("t.tpl", "token: q9z\n");
        Assert.Empty(f.Json("t.tpl").GetProperty("notes").EnumerateArray());
    }

    // ---------------------------------------------------------------- AttachFieldName

    [Fact]
    public void AttachFieldName()
    {
        Assert.Equal("token_url", SettingShapes.AttachFieldName("token_url"));
        Assert.Equal("token-url", SettingShapes.AttachFieldName("Token.URL"));
        Assert.Equal("setting-kind", SettingShapes.AttachFieldName("kind"));
        Assert.Equal(64, SettingShapes.AttachFieldName(new string('a', 80)).Length);
        var culture = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("tr-TR");
            Assert.Equal("token-url", SettingShapes.AttachFieldName("TOKEN.URL"));
        }
        finally
        {
            CultureInfo.CurrentCulture = culture;
        }
    }

    // ---------------------------------------------------------------- no value

    [UnixFact(AttachIsUnix)]
    public void TheRuleLine_Printed()
    {
        using var f = new ScanFixture();
        var plain = Settings(f, "token: q9z\ntoken_url: https://a.example\n").Single();
        Assert.Equal($"sudo tswap extract rule add attach-setting '{f.Root}/s.yaml#token_url@1'", plain.GetProperty("rule").GetString());
    }

    [Fact]
    public void NoValue_InSuggestions_WithoutEntries()
    {
        // GLM r3 M-1: the rows that need no attach entry run on every host.
        using var f = new ScanFixture();
        var ghp = DetectionTests.Ghp;
        f.Write("s.yaml", $"token: \"\"  # tswap: {ghp}\ntoken_url: https://a.example\n");
        var s = f.Json("s.yaml");
        // Brief B5b (#557), item 1: a marker that can't be printed is no target, so the setting gets the no-target note.
        Assert.Equal(JsonValueKind.Null, s.GetProperty("possiblySettings").EnumerateArray().Single().GetProperty("name").ValueKind);
        Assert.DoesNotContain(ghp, s.GetRawText());
        f.Write("m.yaml", "x: hunter2\ny:\n  token: \"\"  # tswap: hunter2\n  token_url: https://a.example\n");
        Assert.Equal(JsonValueKind.Null, f.Json("m.yaml").GetProperty("possiblySettings").EnumerateArray().Single().GetProperty("name").ValueKind);
        f.Write("t.yaml", "token: token\nToken_url: https://a.example\n");
        // Brief B5g (#557), item 1: the field name holds a short stored value (token), which no longer revives the setting;
        // it is suggested with its key path redacted and the never-suggest note (no rule).
        var t = f.Json("t.yaml").GetProperty("possiblySettings").EnumerateArray().Single();
        Assert.Equal("[key]", t.GetProperty("keyPath").GetString());
        Assert.Equal(JsonValueKind.Null, t.GetProperty("rule").ValueKind);
    }

    [UnixFact(AttachIsUnix)]
    public void NoValue_InSettingsNotesOrWouldAttach()
    {
        using var f = new ScanFixture();
        var ghp = DetectionTests.Ghp;
        f.Rules.WithFile($$"""
            {"attach_settings": [
              {"id": "0123456789abcdef", "location": "{{f.Root}}/s.yaml#token_url@1", "value_mac": "{{Mac}}"},
              {"id": "1123456789abcdef", "location": "{{f.Root}}/a.yaml#auth.token_url@1", "value_mac": "{{Mac}}"},
              {"id": "2123456789abcdef", "location": "{{f.Root}}/b.yaml#q9z.k@1", "value_mac": "{{Mac}}"}
            ]}
            """);
        f.Write("s.yaml", $"token: \"\"  # tswap: {ghp}\ntoken_url: https://a.example\n");
        var s = f.Json("s.yaml");
        // Brief B5b (#557), item 1: a marker that can't be printed is no target, so the setting gets the no-target note.
        Assert.Equal(JsonValueKind.Null, s.GetProperty("possiblySettings").EnumerateArray().Single().GetProperty("name").ValueKind);
        Assert.DoesNotContain(ghp, s.GetRawText());

        f.Write("m.yaml", "x: hunter2\ny:\n  token: \"\"  # tswap: hunter2\n  token_url: https://a.example\n");
        Assert.Equal(JsonValueKind.Null, f.Json("m.yaml").GetProperty("possiblySettings").EnumerateArray().Single().GetProperty("name").ValueKind);

        f.Write("a.yaml", "password: auth\nauth: {token: q9z, token_url: https://auth.example.com}\n");
        var (_, stdout, _) = f.Run("--dry-run", "a.yaml");
        var note = f.Json("a.yaml").GetProperty("notes").EnumerateArray().Single();
        Assert.Equal("[key].token_url", note.GetProperty("keyPath").GetString());
        Assert.Contains("remove its entry (sudo tswap extract rule list shows it)", stdout);
        Assert.DoesNotContain("auth", stdout.Replace("/a.yaml", "").Replace("auth.example", ""));

        f.Write("b.yaml", "k: q9z\ntoken: q9z\n");
        var notInFile = f.Json("b.yaml").GetProperty("notes").EnumerateArray().Single();
        Assert.Equal("[key].k", notInFile.GetProperty("keyPath").GetString());

        f.Write("t.yaml", "token: token\nToken_url: https://a.example\n");
        // Brief B5g (#557), item 1: a short stored value in the field name no longer revives the setting (see above).
        var t = f.Json("t.yaml").GetProperty("possiblySettings").EnumerateArray().Single();
        Assert.Equal("[key]", t.GetProperty("keyPath").GetString());
        Assert.Equal(JsonValueKind.Null, t.GetProperty("rule").ValueKind);
    }

    [UnixFact(AttachIsUnix)]
    public void TheFieldGate_EvenWithTheRedactedSegmentCauseOff()
    {
        SettingShapes.RedactedSegmentCauseForTests = false;
        try
        {
            using var f = new ScanFixture();
            f.Rules.WithFile(EntryFile($"{f.Root}/s.yaml#Auth_URL@1"));
            f.Write("s.yaml", "token: q9z\npin: auth_url\nAuth_URL: https://a.example\n");
            var report = f.Json("s.yaml");
            Assert.Empty(report.GetProperty("possiblySettings").EnumerateArray());
            Assert.DoesNotContain(ScanFixture.Items(report), i => i.GetProperty("action").GetString() == "would-attach");
            Assert.DoesNotContain("auth_url", report.GetRawText().Replace("Auth_URL", ""));
        }
        finally
        {
            SettingShapes.RedactedSegmentCauseForTests = true;
        }
    }

    [Fact]
    public void TheDocument_IsAPosition()
    {
        using var f = new ScanFixture();
        var setting = Settings(f, "replicas: 1\ntoken: q9z\ntoken_url: https://a.example\n").Single();
        Assert.Equal("token_url", setting.GetProperty("keyPath").GetString());
        // The rule's entry names a POSIX real path; on Windows the location prints no rule.
        if (!OperatingSystem.IsWindows())
            Assert.EndsWith("s.yaml#token_url@1'", setting.GetProperty("rule").GetString());
        var (_, stdout, _) = f.Run("--dry-run", "s.yaml");
        // Brief B5b (#557), item 1: a setting line names no secret.
        Assert.Contains("  s.yaml line 3: token_url@1 (url)", stdout);
    }
}
