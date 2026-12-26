using System.Globalization;
using System.Text.Json;
using SecretLocator;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using TswapCore.Fields;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.Extract.AttachRunTests;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3b (#171), Task 3: the field plan (D5), staging (D6) and the text half of the report (D7): real runs through
/// <c>extract</c>, and unit rows calling <see cref="AttachFields.Plan"/> or <see cref="ExtractScan.AttachTentatively"/>.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class AttachFieldsTests : IDisposable
{
    public void Dispose()
    {
        AttachFields.SecondPassForTests = false;
        ExtractWrite.BeforeOpenForTests = null;
        ExtractWrite.WriterForTests = null;
        OutputRedaction.MarkForTests = false;
    }

    private const string Id2 = "fedcba9876543210";

    /// <summary>Plants several entries: (key part, the value the MAC is over, id).</summary>
    private static void PlantAll(ScanFixture f, params (string KeyPart, string Value, string Id)[] entries) =>
        f.Rules.WithFile($"{{\"attach_settings\": [{string.Join(", ", entries.Select(e => EntryJson(f, e.Value, e.KeyPart, id: e.Id)))}]}}");

    private static void Ingest(ScanFixture f, string name, string value) => f.Machine.Ok(value, "ingest", name);

    private static void SetField(ScanFixture f, string name, string field, string value, string? by)
    {
        if (by is null)
            f.Machine.Ok("", "field", "set", name, field + "=" + value);
        else
            f.Machine.Ok("", "field", "set", name, field + "=" + value, "--by", by);
    }

    private static readonly string[] ExceptionTexts = ["Refused:", "over a cap", "Secret '", "--by:"];

    private static void NoExceptionText((int Exit, string Out, string Err) run, string row)
    {
        foreach (var text in ExceptionTexts)
        {
            Assert.True(!run.Out.Contains(text, StringComparison.Ordinal), row + ": an exception text on stdout");
            Assert.True(!run.Err.Contains(text, StringComparison.Ordinal), row + ": an exception text on stderr");
        }
    }

    private static string FieldNote(string keyPath, string target, string field, string text, int line = 2) =>
        $"  \u00b7 line {line}  {keyPath}: not attached to {target} as field {field} ({text})\n";

    // ---------------------------------------------------------------- targets and field names

    [UnixFact(Unix)]
    public void Stem_And_AllTargets()
    {
        using (var f = new ScanFixture())
        {
            Plant(f, "12", "db_password_length@1");
            f.Write("a.yaml", "db_password: Zq9-x1\napi_token: Zq9-y1\ndb_password_length: 12\n");

            var run = f.Run("a.yaml");

            Assert.Equal(0, run.Exit);
            Assert.True(Field(f, "a-db_password", "db_password_length") == "12", "not on db_password's secret");
            Assert.Null(Field(f, "a-api_token", "db_password_length"));
            NoValue(run, "stem", "Zq9-x1", "Zq9-y1");
        }
        using (var f = new ScanFixture())
        {
            Plant(f, "300", "token_ttl@1");
            f.Write("a.yaml", "a_password: Zq9-x2\nb_token: Zq9-y2\ntoken_ttl: 300\n");

            var run = f.Run("a.yaml");

            Assert.Equal(0, run.Exit);
            Assert.True(Field(f, "a-a_password", "token_ttl") == "300", "not on a_password's secret");
            Assert.True(Field(f, "a-b_token", "token_ttl") == "300", "not on b_token's secret");
            NoValue(run, "all targets", "Zq9-x2", "Zq9-y2");
        }
    }

    [UnixFact(Unix)]
    public void TrTr_FieldName()
    {
        var culture = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("tr-TR");
            using var f = new ScanFixture();
            Plant(f, "https://auth.example.com/t", "TOKEN_URI@1");
            f.Write("a.yaml", "token: Zq9-x4\nTOKEN_URI: https://auth.example.com/t\n");

            var run = f.Run("a.yaml");

            Assert.Equal(0, run.Exit);
            Assert.True(Field(f, "a-token", "token_uri") == "https://auth.example.com/t", "no token_uri field");
            NoValue(run, "tr-TR", "Zq9-x4");
        }
        finally
        {
            CultureInfo.CurrentCulture = culture;
        }
    }

    [UnixFact(Unix)]
    public void Reserved_Name()
    {
        using var f = new ScanFixture();
        f.Write(".tswap/detection.json", "{\"key_words\": [\"expires\"]}");
        Plant(f, "30", "auth.expires@1");
        f.Write("a.yaml", "auth: {token: Zq9-x3, expires: 30}\n");

        var run = f.Run("a.yaml");

        // Exit 3: the token sits in a flow mapping, which B3a leaves in place (stored).
        Assert.Equal(3, run.Exit);
        Assert.Contains("  \u2713 line 1  auth.expires: kept in place as a setting (an operator rule; not stored)\n      attached to a-auth-token as field setting-expires\n", run.Out);
        Assert.True(Field(f, "a-auth-token", "setting-expires") == "30", "no setting-expires field");
        Assert.Null(Field(f, "a-auth-token", "expires"));
        NoValue(run, "reserved", "Zq9-x3");
    }

    // ---------------------------------------------------------------- ownership (D5.4)

    [UnixFact(Unix)]
    public void Ownership_SameLabel()
    {
        using var f = new ScanFixture();
        Ingest(f, "a-token", "q9z-secret-1");
        SetField(f, "a-token", "token_url", "https://old.example.com/x", Label);
        Plant(f, Url);
        f.Write("a.yaml", Chart);

        var run = f.Run("a.yaml");

        Assert.Equal(0, run.Exit);
        Assert.Contains(AttachedLine, run.Out);
        Assert.True(Field(f, "a-token", "token_url") == Url, "not set to the file's value");
        Assert.Equal(2, History(f, "a-token", "token_url").Count);
        NoValue(run, "same label", "q9z-secret-1", "https://old.example.com/x");
    }

    [UnixFact(Unix)]
    public void Ownership_OtherLabel()
    {
        using var f = new ScanFixture();
        Ingest(f, "a-token", "q9z-secret-1");
        SetField(f, "a-token", "token_url", "https://old.example.com/x", "ops");
        Plant(f, Url);
        f.Write("a.yaml", Chart);

        var run = f.Run("a.yaml");

        Assert.Equal(0, run.Exit);
        Assert.Contains(FieldNote("token_url", "a-token", "token_url", "that field there has another label (ops) or was deleted, and tswap keeps it"), run.Out);
        Assert.True(Field(f, "a-token", "token_url") == "https://old.example.com/x", "the field was overwritten");
        // Brief B5b (#557), item 1: the reverted setting stays in the file, not stored.
        Assert.True(Text(f).EndsWith("\ntoken_url: " + Url + "\n", StringComparison.Ordinal), "token_url left the file");
        Assert.DoesNotContain("a-token_url", Names(f));
        NoValue(run, "other label", "q9z-secret-1", "https://old.example.com/x");
    }

    [UnixFact(Unix)]
    public void Ownership_DeleteMarker()
    {
        using var f = new ScanFixture();
        Ingest(f, "a-token", "q9z-secret-1");
        SetField(f, "a-token", "token_url", "https://old.example.com/x", Label);
        f.Machine.Ok("", "field", "unset", "a-token", "token_url");
        Plant(f, Url);
        f.Write("a.yaml", Chart);

        var run = f.Run("a.yaml");

        Assert.Contains(FieldNote("token_url", "a-token", "token_url", "that field there has another label (none) or was deleted, and tswap keeps it"), run.Out);
        Assert.Null(Field(f, "a-token", "token_url"));
        // Brief B5b (#557), item 1: the reverted setting stays in the file, not stored.
        Assert.DoesNotContain("a-token_url", Names(f));
        Assert.True(Text(f).EndsWith("\ntoken_url: " + Url + "\n", StringComparison.Ordinal), "token_url left the file");
        NoValue(run, "delete marker", "q9z-secret-1", "https://old.example.com/x");
    }

    [UnixFact(Unix)]
    public void Collision()
    {
        using var f = new ScanFixture();
        PlantAll(f, ("a.token_url@1", "https://a.example/x", Id), ("b.token_url@1", "https://b.example/y", Id2));
        f.Write("a.yaml", "a:\n  token: Zq9-same2\n  token_url: https://a.example/x\nb:\n  token: Zq9-same2\n  token_url: https://b.example/y\n");

        var run = f.Run("a.yaml");

        Assert.True(Field(f, "a-a-token", "token_url") == "https://a.example/x", "the first didn't write");
        Assert.Contains(FieldNote("b.token_url", "a-a-token", "token_url", "another rule's value took that field first", 6), run.Out);
        // Brief B5b (#557), item 1: the reverted setting stays in the file, not stored.
        Assert.DoesNotContain("a-b-token_url", Names(f));
        Assert.True(Text(f).EndsWith("\n  token_url: https://b.example/y\n", StringComparison.Ordinal), "b.token_url left the file");
        NoValue(run, "collision", "Zq9-same2", "https://a.example/x", "https://b.example/y");
    }

    // ---------------------------------------------------------------- the own checks (D5.3), unit

    /// <summary>A vault that matches every MAC (the unit rows' tentative attach), otherwise empty.</summary>
    private sealed class MatchingVault : IExtractVault
    {
        public VaultMatch? Find(string value) => null;
        public bool ContainsStored(string text) => false;
        public IReadOnlySet<string> LiveNames => ExtractVault.Empty.LiveNames;
        public FieldSet? Fields(string name) => null;
        public Stamp? WriteStamp(string name) => null;
        public FingerprintIndex Index => ExtractVault.Empty.Index;
        public SecretMatcher Matcher => ExtractVault.Empty.Matcher;
        public bool AttachMatches(AttachEntry entry, string value) => true;
    }

    /// <summary>A dry scan of <c>a.yaml</c> against the empty vault, its verdicts, and the setting attached tentatively.</summary>
    private static (List<ExtractItem> Items, List<SettingShapes.AttachVerdict> Verdicts, ExtractScanResult Result) Scan(ScanFixture f, string text)
    {
        f.Write("a.yaml", text);
        using var _ = new RulesSeams(RulesSeams.Fake(f.Rules), f.Calls);
        var result = ExtractScan.Run(new ExtractRequest([Path.Combine(f.Root, "a.yaml")], f.Root, null, ExtractFileFacts.Instance, _ => { }));
        result.Planned?.Dispose();
        var items = result.Items.ToList();
        var verdicts = SettingShapes.Verdicts(items, result.Files, result.OperatorRules, result.Redaction, ExtractVault.Empty).ToList();
        ExtractScan.AttachTentatively(items, verdicts, new MatchingVault());
        return (items, verdicts, result);
    }

    [UnixFact(Unix)]
    public void Skipped_Each()
    {
        const string Thrown = "--by: refused-label-text";
        var cases = new (string Code, Func<ExtractItem, ExtractItem> Change, bool ThrowingLabel, string? Planned)[]
        {
            ("field-skipped-name", i => i with { Path = KeyPath.Root.Append(new KeySegment(new string('-', 65), null)) }, false, null),
            ("field-skipped-value", i => i with { Value = "https://auth.example.com/x\u200by" }, false, null),
            ("field-skipped-label", i => i, true, null),
            // Brief B5b (#557), item 1 (GLM r4 I1): Chart's token_url is a setting now, so its provisional judgement is too; a
            // non-setting one (its stored outcome) still gives the note: the internal error is for a setting only.
            ("field-skipped-secret", i => i with
            {
                Value = "https://auth.example.com/zq9-planned-1234",
                ProvisionalName = i.ProvisionalName! with { Judgement = i.ProvisionalName!.Judgement.StoredOutcome! },
            }, false, "zq9-planned-1234"),
        };
        foreach (var c in cases)
        {
            using var f = new ScanFixture();
            Plant(f, Url);
            var (items, verdicts, result) = Scan(f, Chart);
            var at = items.FindIndex(i => i.Action is ItemAction.Attached);
            Assert.True(at >= 0, c.Code + ": nothing attached tentatively");
            items[at] = c.Change(items[at]);
            using var planned = new PlannedIndex(c.Planned is null ? [] : [("p", c.Planned)]);
            var records = result.Records.ToList();

            var plan = AttachFields.Plan(items, verdicts, records, new MatchingVault(), planned, new FieldWho("", null, false, false, "extract"),
                _ => c.ThrowingLabel ? throw new TswapException(Thrown) : new FieldWho("", null, false, false, Label), result.Redaction, secondPass: false);

            var note = Assert.Single(plan.Notes);
            Assert.True(note.Code == c.Code, c.Code + ": another code");
            Assert.Empty(plan.Attached);
            Assert.Single(plan.Reverted);
            Assert.True(new[] { note.Name?.Text, note.Field?.Text, note.Label?.Text, note.ToString() }
                .All(t => t is null || !t.Contains(Thrown, StringComparison.Ordinal) && !t.Contains("Refused", StringComparison.Ordinal)), c.Code + ": exception text");
        }
    }

    /// <summary>
    /// Brief B5b (#557), item 1 (MiMo r3 N1): a tentatively attached setting whose value holds a planned value is an
    /// internal error, before any note (through the scan the demotion and never-suggest make it unreachable).
    /// </summary>
    [UnixFact(Unix)]
    public void ASettingHoldingASecret_IsAnInternalError()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        var (items, verdicts, result) = Scan(f, Chart);
        var at = items.FindIndex(i => i.Action is ItemAction.Attached);
        Assert.True(at >= 0, "nothing attached tentatively");
        Assert.True(items[at].ProvisionalName!.Judgement.Action is ItemAction.Setting, "the provisional judgement is not a setting");
        items[at] = items[at] with { Value = "https://auth.example.com/zq9-planned-1234" };
        using var planned = new PlannedIndex([("p", "zq9-planned-1234")]);
        var records = result.Records.ToList();

        var thrown = Assert.Throws<InvalidOperationException>(() => AttachFields.Plan(items, verdicts, records, new MatchingVault(), planned,
            new FieldWho("", null, false, false, "extract"), _ => new FieldWho("", null, false, false, Label), result.Redaction, secondPass: false));
        Assert.True(thrown.Message == "A setting holding a secret value reached attach.", "another message");
    }

    [UnixFact(Unix)]
    public void TwoVerdictsOneItem()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        f.Write("a.yaml", Chart);
        using var _ = new RulesSeams(RulesSeams.Fake(f.Rules), f.Calls);
        var result = ExtractScan.Run(new ExtractRequest([Path.Combine(f.Root, "a.yaml")], f.Root, null, ExtractFileFacts.Instance, _ => { }));
        result.Planned?.Dispose();
        var items = result.Items.ToList();
        var verdicts = SettingShapes.Verdicts(items, result.Files, result.OperatorRules, result.Redaction, ExtractVault.Empty).ToList();
        var one = Assert.Single(verdicts);
        Assert.Null(one.Reason);
        verdicts.Add(one);

        Assert.Throws<InvalidOperationException>(() => ExtractScan.AttachTentatively(items, verdicts, new MatchingVault()));
    }

    // ---------------------------------------------------------------- the caps (D5.5)

    /// <summary>Plants <paramref name="count"/> fields on the secret (one write).</summary>
    private static void Fill(ScanFixture f, string name, int count) =>
        f.Machine.Ok("", ["field", "set", name, .. Enumerable.Range(0, count).Select(i => $"f{i:D2}=v")]);

    [UnixFact(Unix)]
    public void Skipped_Cap()
    {
        using var f = new ScanFixture();
        Ingest(f, "a-token", "q9z-secret-1");
        // 63 planted, the run's own consumers makes 64: the attachment would be the 65th.
        Fill(f, "a-token", FieldRules.MaxLiveFields - 1);
        Plant(f, Url);
        f.Write("a.yaml", "token: 'q9z-secret-1'\ntoken_url: " + Url + "\n");

        var run = f.Run("a.yaml");

        Assert.Contains(FieldNote("token_url", "a-token", "token_url", "the secret's fields would be over their limits"), run.Out);
        Assert.NotNull(Field(f, "a-token", "consumers"));
        Assert.Null(Field(f, "a-token", "token_url"));
        // Brief B5b (#557), item 1: the reverted setting stays in the file, not stored.
        Assert.DoesNotContain("a-token_url", Names(f));
        Assert.True(Text(f).EndsWith("\ntoken_url: " + Url + "\n", StringComparison.Ordinal), "token_url left the file");
        NoExceptionText(run, "cap");
        NoValue(run, "cap", "q9z-secret-1");
    }

    [UnixFact(Unix)]
    public void Cap_ReverseOrder()
    {
        using var f = new ScanFixture();
        Ingest(f, "a-token", "q9z-secret-1");
        // 62 planted and consumers: room for one attachment.
        Fill(f, "a-token", FieldRules.MaxLiveFields - 2);
        PlantAll(f, ("token_url@1", Url, Id), ("token_ttl@1", "300", Id2));
        f.Write("a.yaml", "token: 'q9z-secret-1'\ntoken_url: " + Url + "\ntoken_ttl: 300\n");

        var run = f.Run("a.yaml");

        Assert.True(Field(f, "a-token", "token_url") == Url, "the first attachment was dropped");
        Assert.Null(Field(f, "a-token", "token_ttl"));
        Assert.Contains(FieldNote("token_ttl", "a-token", "token_ttl", "the secret's fields would be over their limits", 3), run.Out);
        NoExceptionText(run, "reverse order");
        NoValue(run, "reverse order", "q9z-secret-1");
    }

    // ---------------------------------------------------------------- reverting (D5.6)

    [UnixFact(Unix)]
    public void Reverts_WhenAllDropped()
    {
        using var f = new ScanFixture();
        Ingest(f, "a-token", "q9z-secret-1");
        SetField(f, "a-token", "token_url", "https://old.example.com/x", "ops");
        Plant(f, Url);
        var path = f.Write("a.yaml", Chart);

        var run = f.Run("a.yaml");

        Assert.Equal(0, run.Exit);
        // Brief B5b (#557), item 1: reverted to its setting: suggested, left in the file, not stored.
        Assert.True(run.Out.Contains("  a.yaml line 2: token_url@1 (url)\n", StringComparison.Ordinal), "no suggestion");
        Assert.True(File.ReadAllText(path).EndsWith("\ntoken_url: " + Url + "\n", StringComparison.Ordinal), "token_url left the file");
        Assert.DoesNotContain("a-token_url", Names(f));
        NoValue(run, "reverts", "q9z-secret-1", "https://old.example.com/x");
    }

    [UnixFact(Unix)]
    public void StaysAttached_WhenOneSurvives()
    {
        using var f = new ScanFixture();
        Ingest(f, "a-b_token", "Zq9-y2");
        SetField(f, "a-b_token", "token_ttl", "1", "ops");
        Plant(f, "300", "token_ttl@1");
        var path = f.Write("a.yaml", "a_password: Zq9-x2\nb_token: Zq9-y2\ntoken_ttl: 300\n");

        var run = f.Run("a.yaml");

        Assert.Equal(0, run.Exit);
        Assert.Contains("  \u2713 line 3  token_ttl: kept in place as a setting (an operator rule; not stored)\n", run.Out);
        Assert.Contains("      attached to a-a_password as field token_ttl\n", run.Out);
        Assert.Contains(FieldNote("token_ttl", "a-b_token", "token_ttl", "that field there has another label (ops) or was deleted, and tswap keeps it", 3), run.Out);
        Assert.True(Field(f, "a-a_password", "token_ttl") == "300", "not attached to the survivor");
        Assert.True(Field(f, "a-b_token", "token_ttl") == "1", "the kept field changed");
        Assert.DoesNotContain("a-token_ttl", Names(f));
        Assert.EndsWith("token_ttl: 300\n", File.ReadAllText(path));
        NoValue(run, "stays attached", "Zq9-x2", "Zq9-y2");
    }

    [UnixFact(Unix)]
    public void NoExceptionText_InAnyDrop()
    {
        using var f = new ScanFixture();
        Ingest(f, "a-token", "q9z-secret-1");
        SetField(f, "a-token", "token_url", "https://old.example.com/x", "ops");
        Fill(f, "a-token", FieldRules.MaxLiveFields - 3);
        PlantAll(f, ("token_url@1", Url, Id), ("token_ttl@1", "300", Id2));
        f.Write("a.yaml", "token: 'q9z-secret-1'\ntoken_url: " + Url + "\ntoken_ttl: 300\ntoken_port: 8080\n");

        var run = f.Run("a.yaml");

        NoExceptionText(run, "drops");
        NoValue(run, "drops", "q9z-secret-1", "https://old.example.com/x");
    }

    // ---------------------------------------------------------------- staging (D6)

    [UnixFact(Unix)]
    public void MarkerTargetRecord_Staged()
    {
        using var f = new ScanFixture();
        Ingest(f, "s1", "s1-value-Zq9");
        Plant(f, Url);
        const string Text0 = "token: \"\"  # tswap: s1\ntoken_url: " + Url + "\n";
        var path = f.Write("a.yaml", Text0);
        var records = f.Machine.RecordFiles.Length;
        ExtractWrite.BeforeOpenForTests = () => SetField(f, "s1", "late", "1", null);

        var run = f.Run("a.yaml");

        Assert.Equal(1, run.Exit);
        Assert.Contains("The vault changed while extract ran ('s1'); nothing was written. Run extract again.", run.Err);
        Assert.True(File.ReadAllText(path) == Text0, "the file was written");
        Assert.Null(Field(f, "s1", "token_url"));
        Assert.Equal(records, f.Machine.RecordFiles.Length);
        NoValue(run, "marker record staged", "s1-value-Zq9");
    }

    /// <summary>Counts the writes per record name.</summary>
    private sealed class CountingWriter(IExtractVaultWriter inner, Dictionary<string, int> writes) : IExtractVaultWriter
    {
        public SecretInfo? Find(string name) => inner.Find(name);
        public RecordMetadata? Record(string name) => inner.Record(name);
        public FieldSet? Fields(string name) => inner.Fields(name);

        public void SetValue(string name, string value, DateTime created, IReadOnlyList<FieldEdit> fields, FieldWho who)
        {
            writes[name] = writes.GetValueOrDefault(name) + 1;
            inner.SetValue(name, value, created, fields, who);
        }

        public void SetFields(string name, IReadOnlyList<FieldEdit> edits, FieldWho who)
        {
            writes[name] = writes.GetValueOrDefault(name) + 1;
            inner.SetFields(name, edits, who);
        }

        public void Commit() => inner.Commit();
        public void Dispose() => inner.Dispose();
    }

    [UnixFact(Unix)]
    public void OneWrite_TwoLabels()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        f.Write("a.yaml", Chart);
        var writes = new Dictionary<string, int>(StringComparer.Ordinal);
        ExtractWrite.WriterForTests = w => new CountingWriter(w, writes);

        var run = f.Run("a.yaml");

        Assert.Equal(0, run.Exit);
        Assert.Equal(1, writes["a-token"]);
        Assert.Equal("extract", Assert.Single(History(f, "a-token", "consumers")).GetProperty("by").GetString());
        Assert.Equal(Label, Assert.Single(History(f, "a-token", "token_url")).GetProperty("by").GetString());
        NoValue(run, "one write", "q9z-secret-1");
    }

    [UnixFact(Unix)]
    public void SecondPass_DropsNothing()
    {
        using var f = new ScanFixture();
        Ingest(f, "a-token", "q9z-secret-1");
        SetField(f, "a-token", "token_url", "https://old.example.com/x", "ops");
        PlantAll(f, ("token_url@1", Url, Id), ("token_ttl@1", "300", Id2));
        const string Text0 = "token: q9z-secret-1\ntoken_url: " + Url + "\ntoken_ttl: 300\n";
        var path = f.Write("a.yaml", Text0);
        var records = f.Machine.RecordFiles.Length;
        AttachFields.SecondPassForTests = true;

        var run = f.Run("a.yaml");

        Assert.Equal((1, ""), (run.Exit, run.Out));
        Assert.Contains(ExtractCommand.InternalError(new InvalidOperationException()), run.Err);
        Assert.True(File.ReadAllText(path) == Text0, "the file was written");
        Assert.Null(Field(f, "a-token", "token_ttl"));
        Assert.Equal(records, f.Machine.RecordFiles.Length);
        NoValue(run, "second pass", "q9z-secret-1", "https://old.example.com/x");
    }

    // ---------------------------------------------------------------- re-pointing (D5.11)

    [UnixFact(Unix)]
    public void RePointed_AfterSort()
    {
        using var f = new ScanFixture();
        Ingest(f, "held", "zq9-held-5555");
        PlantAll(f, ("token_url@1", Url, Id), ("token_ttl@1", "301", Id2));
        f.Write("a.yaml", "alpha_password: Zq9-alpha-1\n# old zq9-held-5555\ntoken: q9z-secret-1\ntoken_url: " + Url + "\ntoken_ttl: 300\n");

        var run = f.Run("a.yaml");

        Assert.Equal(3, run.Exit);
        Assert.DoesNotContain("extract stopped after it stored", run.Err);
        Assert.Contains("  \u2713 line 4  token_url: kept in place as a setting (an operator rule; not stored)\n      attached to a-token as field token_url\n", run.Out);
        Assert.Contains("  \u00b7 line 5  token_ttl: the attach rule for this location does nothing (the value, or the vault key, differs", run.Out);
        Assert.True(Field(f, "a-token", "token_url") == Url, "no field");
        NoValue(run, "re-pointed", "q9z-secret-1", "zq9-held-5555", "Zq9-alpha-1");
    }

    // ---------------------------------------------------------------- the text (D7)

    [UnixFact(Unix)]
    public void Text_Attached()
    {
        using var f = new ScanFixture();
        Plant(f, Url);
        f.Write("a.yaml", Chart);

        var run = f.Run("a.yaml");

        Assert.Contains("\n  \u2713 line 2  token_url: kept in place as a setting (an operator rule; not stored)\n      attached to a-token as field token_url\n", run.Out);
    }

    [Fact]
    public void Text_Notes()
    {
        // The reachable codes are pinned through runs (Ownership_*, Collision, Skipped_Cap, ValueChanged); here the exact text of
        // every code through the renderer's own template, as NoteLine fills it.
        var expected = new Dictionary<string, string>
        {
            ["field-kept"] = "that field there has another label (<x>) or was deleted, and tswap keeps it",
            ["field-name-collision"] = "another rule's value took that field first",
            ["field-skipped-name"] = "the key doesn't make a valid field name",
            ["field-skipped-value"] = "the value can't be held in a field",
            ["field-skipped-label"] = "the rule's label can't be a field label",
            ["field-skipped-secret"] = "the value holds a stored or planned secret value",
            ["field-skipped-cap"] = "the secret's fields would be over their limits",
        };
        Assert.Equal(expected.Keys.Order(), ReportTemplates.FieldNoteTexts.Keys.Order());
        foreach (var (code, text) in expected)
            Assert.True(ReportTemplates.FieldNoteTexts[code] == text, code);
        Assert.Equal("  \u00b7 line <n>  <x>: not attached to <x> as field <x> ({0})", ReportTemplates.FieldNote);
        Assert.Equal("the value, or the vault key, differs from the one typed at rule add; if the setting is right, add the location again",
            ReportTemplates.NoteTexts["value-changed"]);
    }

    [UnixFact(Unix)]
    public void Label_Redacted()
    {
        using var f = new ScanFixture();
        const string Stored = "zq9-label-secret-77";
        Ingest(f, "lbl", Stored);
        Ingest(f, "a-token", "q9z-secret-1");
        SetField(f, "a-token", "token_url", "https://old.example.com/x", Stored);
        Plant(f, Url);
        f.Write("a.yaml", Chart);

        var run = f.Run("a.yaml");
        var json = f.Run("--json", "a.yaml");

        Assert.Contains("  \u00b7 line 2  token_url: not attached to a-token as field token_url (that field there has another label (", run.Out);
        NoValue(run, "label", Stored, "q9z-secret-1", "https://old.example.com/x");
        NoValue(json, "label (json)", Stored, "q9z-secret-1", "https://old.example.com/x");
    }

    [UnixFact(Unix)]
    public void Templates_Listed_Text()
    {
        var templates = ReportTemplates.Lines.Select(TemplateForm.Template).ToHashSet();
        var scenarios = new List<Action<ScanFixture>>
        {
            f => { Plant(f, Url); f.Write("a.yaml", Chart); },
            f => { Plant(f, "https://auth.example.com/other"); f.Write("a.yaml", Chart); },
            f => { Ingest(f, "a-token", "q9z-secret-1"); SetField(f, "a-token", "token_url", "https://old.example.com/x", "ops"); Plant(f, Url); f.Write("a.yaml", Chart); },
            f => { Ingest(f, "a-token", "q9z-secret-1"); SetField(f, "a-token", "token_url", "https://old.example.com/x", Label);
                   f.Machine.Ok("", "field", "unset", "a-token", "token_url"); Plant(f, Url); f.Write("a.yaml", Chart); },
            f => { PlantAll(f, ("a.token_url@1", "https://a.example/x", Id), ("b.token_url@1", "https://b.example/y", Id2));
                   f.Write("a.yaml", "a:\n  token: Zq9-same2\n  token_url: https://a.example/x\nb:\n  token: Zq9-same2\n  token_url: https://b.example/y\n"); },
            f => { Ingest(f, "a-token", "q9z-secret-1"); Fill(f, "a-token", FieldRules.MaxLiveFields - 1); Plant(f, Url);
                   f.Write("a.yaml", "token: 'q9z-secret-1'\ntoken_url: " + Url + "\n"); },
        };
        var n = 0;
        foreach (var setup in scenarios)
        {
            using var f = new ScanFixture();
            setup(f);
            OutputRedaction.MarkForTests = true;
            (int Exit, string Out, string Err) run;
            try
            {
                run = f.Run("a.yaml");
            }
            finally
            {
                OutputRedaction.MarkForTests = false;
            }
            foreach (var line in run.Out.Split('\n').Where(l => l.Length > 0))
                Assert.True(templates.Contains(TemplateForm.Of(line)), $"scenario {n}: a stdout line is no template");
            n++;
        }
    }
}
