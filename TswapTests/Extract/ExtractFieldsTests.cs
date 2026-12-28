using System.Text;
using System.Text.Json;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using TswapCore.Fields;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3a (#171), Task 4: the fields each planned record carries (D6): <c>consumers</c>, <c>kind</c> and
/// <c>plain-type</c>, and the caps trial. Asserted on the planned records (<see cref="ExtractScanResult.Records"/>, read
/// through <see cref="ExtractCommand.ResultObserverForTests"/>); the rows that need a vault write are Task 7's.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExtractFieldsTests
{
    private sealed record Scan((int Exit, string Out, string Err) Run, ExtractScanResult Result, JsonElement Json);

    private static Scan Run(ScanFixture f, params string[] paths)
    {
        ExtractScanResult? result = null;
        ExtractCommand.ResultObserverForTests = r => result = r;
        try
        {
            var run = f.Run(["--dry-run", .. paths]);
            Assert.True(result is not null, "the observer saw no scan");
            var (_, json, _) = f.Run(["--dry-run", "--json", .. paths]);
            return new Scan(run, result!, JsonDocument.Parse(json).RootElement.Clone());
        }
        finally
        {
            ExtractCommand.ResultObserverForTests = null;
        }
    }

    private static PlannedRecord Record(Scan scan, string name) => Assert.Single(scan.Result.Records, r => r.Name == name);

    /// <summary>The value an edit sets <paramref name="field"/> to, or null when the record has no such edit.</summary>
    private static string? Edit(PlannedRecord record, string field) => record.Edits.SingleOrDefault(e => e.Name == field)?.Value;

    private static bool HasEdit(PlannedRecord record, string field) => record.Edits.Any(e => e.Name == field);

    private static List<JsonElement> Notes(Scan scan, string code) =>
        [.. scan.Json.GetProperty("notes").EnumerateArray().Where(n => n.GetProperty("code").GetString() == code)];

    private static string Repo(ScanFixture f) => Path.GetFileName(f.Root);

    [Fact]
    public void Consumers_InWorkTree()
    {
        using var f = new ScanFixture();
        Directory.CreateDirectory(Path.Combine(f.Root, "repo", ".git"));
        f.Write(Path.Combine("repo", "app", "values.yaml"), "db:\n  password: Zq9-in-work-tree\n");

        var scan = Run(f, Path.Combine("repo", "app", "values.yaml"));

        Assert.Equal("file:repo/app/values.yaml#db.password", Edit(Record(scan, "app-values-db-password"), ExtractFields.Consumers));
    }

    [Fact]
    public void Consumers_OutsideWorkTree()
    {
        using var f = new ScanFixture();
        Directory.Delete(Path.Combine(f.Root, ".git"));
        var path = f.Write("values.yaml", "db:\n  password: Zq9-outside\n");
        var real = ExtractFileFacts.Instance.RealPath(path)!.Replace('\\', '/');

        var scan = Run(f, "values.yaml");

        var name = Assert.Single(scan.Result.Records).Name;
        Assert.Equal($"file:{real}#db.password", Edit(Record(scan, name), ExtractFields.Consumers));
    }

    [Fact]
    public void Consumers_RedactedKey()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "x-hunter2-y: {password: hunter2}\n");

        var scan = Run(f, "a.yaml");

        Assert.Equal($"file:{Repo(f)}/a.yaml#[key].password", Edit(Assert.Single(scan.Result.Records), ExtractFields.Consumers));
        ExtractVaultTests.NoValue(scan.Run, "redacted key", "hunter2");
    }

    [Fact]
    public void Consumers_TwoOccurrences()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: Zq9-two-files\n");
        f.Write("b.yaml", "password: Zq9-two-files\n");

        var scan = Run(f, "a.yaml", "b.yaml");

        Assert.Equal($"file:{Repo(f)}/a.yaml#password\nfile:{Repo(f)}/b.yaml#password", Edit(Record(scan, "a-password"), ExtractFields.Consumers));
    }

    [Fact]
    public void Consumers_Rerun_AddsNothing()
    {
        using var f = new ScanFixture();
        // An NFD folder name: the stored field is NFC (FieldRules.NormaliseValue); the run's line compares equal after it.
        var folder = "caf\u0065\u0301";
        f.Write(Path.Combine(folder, "a.yaml"), "password: Zq9-rerun-value\n");
        f.Machine.Ok("Zq9-rerun-value", "ingest", "a-password");
        f.Machine.Ok("", "field", "set", "a-password", $"consumers=file:{Repo(f)}/{folder}/a.yaml#password");

        var scan = Run(f, Path.Combine(folder, "a.yaml"));

        var record = Record(scan, "a-password");
        Assert.False(HasEdit(record, ExtractFields.Consumers), "a line equal after NFC was added again");
    }

    [Fact]
    public void Consumers_ExistingLinesKept()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-existing-value", "ingest", "db-pass");
        f.Machine.Ok("", "field", "set", "db-pass", "consumers=k8s:ns/s#k");
        f.Write("a.yaml", "password: Zq9-existing-value\n");

        var scan = Run(f, "a.yaml");

        Assert.Equal($"k8s:ns/s#k\nfile:{Repo(f)}/a.yaml#password", Edit(Record(scan, "db-pass"), ExtractFields.Consumers));
    }

    [Fact]
    public void Consumers_OverCap()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-overcap-value", "ingest", "db-pass");
        f.Machine.Ok("", "field", "set", "db-pass", "consumers=" + new string('c', 4090));
        f.Write("a.yaml", "password: Zq9-overcap-value\n");

        var scan = Run(f, "a.yaml");

        Assert.False(HasEdit(Record(scan, "db-pass"), ExtractFields.Consumers));
        var note = Assert.Single(Notes(scan, "consumers-skipped"));
        Assert.Equal("db-pass", note.GetProperty("name").GetString());
        Assert.Equal("password", note.GetProperty("keyPath").GetString());
        Assert.Contains("  · line 1  password: not recorded in db-pass's consumers field (too long, a character a field can't hold, or a stored value in it)", scan.Run.Out);
        Assert.Equal(0, scan.Run.Exit);
    }

    [Fact]
    public void Consumers_HoldsStoredValue()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("folderstored", "ingest", "other");
        f.Write(Path.Combine("folderstored", "a.yaml"), "password: Zq9-folder-value\n");

        var scan = Run(f, Path.Combine("folderstored", "a.yaml"));

        var record = Assert.Single(scan.Result.Records);
        Assert.False(HasEdit(record, ExtractFields.Consumers));
        // PR #530 r1 (MiMo M6): the other fields stay, and the note's line and JSON are pinned.
        Assert.Equal(["kind", "plain-type"], record.Edits.Select(e => e.Name));
        var note = Assert.Single(Notes(scan, "consumers-skipped"));
        Assert.False(note.TryGetProperty("reason", out _)); // #534: only a line break has one
        Assert.Equal(("password", "a-password"), (note.GetProperty("keyPath").GetString(), note.GetProperty("name").GetString()));
        Assert.Contains("  · line 1  password: not recorded in a-password's consumers field (too long, a character a field can't hold, or a stored value in it)",
            scan.Run.Out);
        Assert.Equal(0, scan.Run.Exit);
    }

    [Fact]
    public void Consumers_FormatCharacter()
    {
        using var f = new ScanFixture();
        var folder = "a\u200Db";
        f.Write(Path.Combine(folder, "a.yaml"), "password: Zq9-format-value\n");

        var scan = Run(f, Path.Combine(folder, "a.yaml"));

        var record = Assert.Single(scan.Result.Records);
        Assert.False(HasEdit(record, ExtractFields.Consumers));
        Assert.Single(Notes(scan, "consumers-skipped"));
        Assert.Equal("converted", ScanFixture.Items(scan.Json)[0].GetProperty("action").GetString());
        Assert.Equal(0, scan.Run.Exit);
    }

    /// <summary>
    /// PR #530 r1 (GLM M1, controller ruling): a file name with a line feed (legal on Unix) would store the line as two
    /// lines, and each rerun would add it again until the cap: such a line is skipped with the note.
    /// </summary>
    [UnixFact("a line feed in a file name")]
    public void Consumers_LineFeedInAFileName()
    {
        using var f = new ScanFixture();
        var folder = "a\nb";
        f.Write(Path.Combine(folder, "a.yaml"), "password: Zq9-lf-value\n");

        var scan = Run(f, Path.Combine(folder, "a.yaml"));

        Assert.False(HasEdit(Assert.Single(scan.Result.Records), ExtractFields.Consumers));
        // #534: the note says what is wrong with it, not the reasons that don't apply.
        Assert.Equal("line-break", Assert.Single(Notes(scan, "consumers-skipped")).GetProperty("reason").GetString());
        Assert.Contains("  · line 1  password: not recorded in a-password's consumers field (a line break in the file's path or the key; the field has one entry per line)",
            scan.Run.Out, StringComparison.Ordinal);
        Assert.DoesNotContain("too long, a character", scan.Run.Out, StringComparison.Ordinal);
        Assert.Equal("converted", ScanFixture.Items(scan.Json)[0].GetProperty("action").GetString());
        Assert.Equal(0, scan.Run.Exit);
    }

    [Fact]
    public void Kind_EachBuiltIn()
    {
        using var f = new ScanFixture();
        const string Jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVl";
        f.Write("a.yaml",
            "tls: \"-----BEGIN PRIVATE KEY-----\\nMIIBVQIBADANBgkqhkiG9w0BAQEF\\n-----END PRIVATE KEY-----\\n\"\n" +
            "db_url: postgres://u:p4ss-word@h/d\n" +
            "connection_string: \"Server=x;Password=y-conn-77\"\n" +
            $"jwt: {Jwt}\n" +
            "gh: ghp_abcdefghijklmnopqrstuvwxyz0123456789\n" +
            "passphrase: Zq9-phrase-value\n");

        var scan = Run(f, "a.yaml");

        string? Kind(string name) => Edit(Record(scan, name), ExtractFields.Kind);
        Assert.Equal(["private-key", "connection-string", "connection-string", "token", "token", "password"],
            new[] { "a-tls", "a-db_url", "a-connection_string", "a-jwt", "a-gh", "a-passphrase" }.Select(Kind));
    }

    [Fact]
    public void Kind_Order()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVl\n");

        var scan = Run(f, "a.yaml");

        Assert.Equal("token", Edit(Record(scan, "a-password"), ExtractFields.Kind));
    }

    [Fact]
    public void Kind_None()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile("{\"value_prefixes\": [\"acme_\"]}");
        f.Write("a.yaml", "api_token: Zq9-plain-token\nnote: acme_12345678abcdef\n");

        var scan = Run(f, "a.yaml");

        Assert.False(HasEdit(Record(scan, "a-api_token"), ExtractFields.Kind));
        Assert.False(HasEdit(Record(scan, "a-note"), ExtractFields.Kind));
    }

    [Fact]
    public void Kind_NotOnReuse()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-reused-pass", "ingest", "db-pass");
        f.Write("a.yaml", "password: Zq9-reused-pass\n");

        var scan = Run(f, "a.yaml");

        Assert.False(HasEdit(Record(scan, "db-pass"), ExtractFields.Kind));
    }

    [Fact]
    public void PlainType_New()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "pin: 1234\npwd: hunter2\ntoken: 1_000\n");

        var scan = Run(f, "a.yaml");

        Assert.Equal(["int/int", "str/str", "str/int"],
            new[] { "a-pin", "a-pwd", "a-token" }.Select(n => Edit(Record(scan, n), FieldRules.PlainTypeField)));
    }

    [Fact]
    public void PlainType_NotForQuoted()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "pwd: \"x\"\n");

        var scan = Run(f, "a.yaml");

        Assert.False(HasEdit(Record(scan, "a-pwd"), FieldRules.PlainTypeField));
    }

    [Fact]
    public void PlainType_ReuseWithout()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-reuse-plain", "ingest", "db-pass");
        f.Write("a.yaml", "password: Zq9-reuse-plain\n");

        var scan = Run(f, "a.yaml");

        Assert.Equal("str/str", Edit(Record(scan, "db-pass"), FieldRules.PlainTypeField));
    }

    [Fact]
    public void PlainType_ReuseConflict()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("1234", "ingest", "pin-a");
        f.Machine.Ok("", "field", "set", "pin-a", "plain-type=str/str");
        f.Write("a.yaml", "pin: 1234\n");

        var scan = Run(f, "a.yaml");

        var item = Assert.Single(ScanFixture.Items(scan.Json));
        Assert.Equal(("left-in-place", "type-conflict", "pin-a"),
            (item.GetProperty("action").GetString(), item.GetProperty("reason").GetString(), item.GetProperty("name").GetString()));
        Assert.False(HasEdit(Record(scan, "pin-a"), FieldRules.PlainTypeField));
        Assert.Equal(3, scan.Run.Exit);
        Assert.Contains("The secret it matches holds a value of another type for unquoted use.", scan.Run.Out);
    }

    /// <summary>Sets <paramref name="count"/> fields on <paramref name="name"/> with values of <paramref name="length"/> characters.</summary>
    private static void Fields(ScanFixture f, string name, int count, int length, int from = 0)
    {
        var json = "{" + string.Join(",", Enumerable.Range(from, count).Select(i => $"\"f{i:D2}\":\"{new string('v', length)}\"")) + "}";
        f.Machine.Ok("", "field", "set", name, json);
    }

    private static int EncodedBytes(ScanFixture f, string name) =>
        FieldsCodec.Encode(FieldsCodec.TryGet(ReadRecord(f.Machine, f.VaultKey, name).Extensions)!).Length;

    [Fact]
    public void Caps_DropConsumersFirst()
    {
        using var f = new ScanFixture();
        // A probe secret with the same fields measures the encoding; db-pass's 62nd field then leaves 200 bytes under the cap.
        f.Machine.Ok("Zq9-probe-value", "ingest", "db-probe");
        // PR #530 r2 (Windows CI): 950-character fields, so 61 of them stay under the cap where a field's who record is
        // longer (a DOMAIN\user name, the elevated flag: Windows took 61 x 1000 over 64 KiB).
        Fields(f, "db-probe", 61, 950);
        Fields(f, "db-probe", 1, 200, from: 61);
        var length = 200 + (FieldRules.MaxEncodedBytes - 200 - EncodedBytes(f, "db-probe"));
        f.Machine.Ok("Zq9-caps-value", "ingest", "db-pass");
        Fields(f, "db-pass", 61, 950);
        Fields(f, "db-pass", 1, length, from: 61);
        Assert.InRange(FieldRules.MaxEncodedBytes - EncodedBytes(f, "db-pass"), 150, 250);
        const string Key = "a_rather_long_mapping_key_so_each_consumers_line_takes_room";
        f.Write("a.yaml", $"{Key}:\n  password: Zq9-caps-value\n");
        f.Write("b.yaml", $"{Key}:\n  password: Zq9-caps-value\n");

        var scan = Run(f, "a.yaml", "b.yaml");

        var record = Record(scan, "db-pass");
        // PR #530 r1 (MiMo M6): plain-type alone is written; both consumers lines are dropped, each with its note.
        Assert.Equal([(FieldRules.PlainTypeField, "str/str")], record.Edits.Select(e => (e.Name, e.Value)));
        Assert.Equal([("a.yaml", "db-pass"), ("b.yaml", "db-pass")],
            Notes(scan, "consumers-skipped").Select(n => (n.GetProperty("path").GetString(), n.GetProperty("name").GetString())));
        Assert.Equal(0, scan.Run.Exit);
    }

    [Fact]
    public void Caps_DropPlainType()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-full-value", "ingest", "db-pass");
        Fields(f, "db-pass", FieldRules.MaxLiveFields, 4);
        f.Write("a.yaml", "password: Zq9-full-value\n");

        var scan = Run(f, "a.yaml");

        var item = Assert.Single(ScanFixture.Items(scan.Json));
        Assert.Equal(("left-in-place", "style-not-exact", "db-pass", "vault"),
            (item.GetProperty("action").GetString(), item.GetProperty("reason").GetString(), item.GetProperty("name").GetString(),
                item.GetProperty("reused").GetString()));
        Assert.Empty(Record(scan, "db-pass").Edits);
        Assert.Equal(3, scan.Run.Exit);
        Assert.DoesNotContain("fields", scan.Run.Err);
        Assert.DoesNotContain("Secret 'db-pass'", scan.Run.Err + scan.Run.Out);
    }
}
