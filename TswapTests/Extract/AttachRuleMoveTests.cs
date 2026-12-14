using System.Text;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Brief B3c (#171), Task 5: <c>sudo tswap extract rule move attach-setting &lt;old&gt; &lt;new&gt;</c> (D7), in process.</summary>
[Collection(StaticSeamCollection.Name)]
public sealed class AttachRuleMoveTests
{
    private const string Url = AttachRunTests.Url;
    private const string Chart = AttachRunTests.Chart;

    /// <summary>A clone at <c>a/</c> with an entry for its location (L1), and the same file at <c>b/</c> (L2).</summary>
    private static (string L1, string L2, AttachEntry Entry) Clone(AddFixture f, bool copy = true)
    {
        f.Write("a/a.yaml", Chart);
        var l1 = f.Location("a/a.yaml");
        f.Terminal.Answer(Url);
        Assert.Equal(0, f.Add(l1).Exit);
        if (copy)
            f.Write("b/a.yaml", Chart);
        return (l1, f.Location("b/a.yaml"), Assert.Single(f.Entries()));
    }

    private static void Refused((int Exit, string Out, string Err) run, string expected, string row)
    {
        Assert.True(run.Exit == 1 && run.Out == "", $"{row}: exit {run.Exit}");
        Assert.True(run.Err.Contains(expected, StringComparison.Ordinal), $"{row}: the refusal text is missing");
        AttachRuleAddTests.NoValue(run, row);
    }

    [LinuxFact]
    public void Moves()
    {
        using var f = new AddFixture();
        var (l1, l2, entry) = Clone(f);
        Assert.Equal(0, f.Scan.Run(f.Root + "/a/a.yaml").Exit); // attached at L1 under the entry's label
        f.Terminal.Answer(Url);

        var run = f.Move(l1, l2);

        Assert.True(run.Exit == 0, $"exit {run.Exit}");
        TextAssert.Same(run.Out, $"Moved '{l1}' to '{l2}' in attach_settings in {FakeRulesFileSystem.RulesPath}.\n");
        AttachRuleAddTests.NoValue(run, "moves");
        var moved = Assert.Single(f.Entries());
        Assert.Equal((entry.Id, entry.ValueMac, l2), (moved.Id, moved.ValueMac, moved.Location));
        TextAssert.Has(f.Terminal.Text, $"Moved {l1} to {l2} = {Url}, beside token.\n");
        var next = f.Scan.Run(f.Root + "/b/a.yaml");
        TextAssert.Has(next.Out, AttachRunTests.AttachedLine);
        Assert.All(AttachRunTests.History(f.Scan, "a-token", "token_url"), h => Assert.Equal("extract:" + entry.Id, h.GetProperty("by").GetString()));
    }

    /// <summary>Brief B3d (#171), D1: rule move attach-setting's write keeps the operator's policy keys.</summary>
    [LinuxFact]
    public void Write_KeepsPolicy_AttachMove()
    {
        using var f = new AddFixture();
        f.Rules.WithFile(PolicyFile.Json());
        var (l1, l2, entry) = Clone(f);
        f.Terminal.Answer(Url);
        var run = f.Move(l1, l2);
        Assert.True(run.Exit == 0, $"exit {run.Exit}");
        var moved = Assert.Single(f.Entries());
        Assert.Equal((entry.Id, l2), (moved.Id, moved.Location));
        PolicyFile.Kept(f.RulesBytes!, "move");
    }

    [LinuxFact]
    public void Same()
    {
        using var f = new AddFixture();
        var (l1, _, _) = Clone(f);
        var asked = f.Rules.Asked.Count;
        var reads = f.Terminal.AnswerReads;
        Refused(f.Move(l1, l1), AttachRuleChecks.MoveSameRefusal, "same");
        Assert.True(f.Rules.Asked.Count == asked && f.Terminal.AnswerReads == reads, "something was read");
    }

    [LinuxFact]
    public void NoOld_NewTaken()
    {
        using var f = new AddFixture();
        var (l1, l2, _) = Clone(f);
        var challenges = f.Scan.Machine.Keys.Challenges.Count;
        var reads = f.Terminal.AnswerReads;
        Refused(f.Move(l2, f.Location("c/a.yaml")), ExtractAttachRule.NoOldEntry(l2), "no old");
        f.Terminal.Answer(Url);
        Assert.Equal(0, f.Add(l2).Exit); // L2 now has an entry of its own
        challenges = f.Scan.Machine.Keys.Challenges.Count;
        reads = f.Terminal.AnswerReads;
        Refused(f.Move(l1, l2), ExtractAttachRule.NewTaken(l2), "new taken");
        Assert.True(f.Scan.Machine.Keys.Challenges.Count == challenges && f.Terminal.AnswerReads == reads, "the vault or the prompt was reached");
    }

    [LinuxFact]
    public void MacMismatch()
    {
        using var f = new AddFixture();
        var (l1, l2, _) = Clone(f, copy: false);
        const string Changed = "https://auth.example.com/oauth/changed";
        f.Write("b/a.yaml", Chart.Replace(Url, Changed, StringComparison.Ordinal));
        var before = f.RulesBytes;
        f.Terminal.Answer(Changed); // matches the file, not the MAC

        var run = f.Move(l1, l2);

        Refused(run, ExtractAttachRule.MacMismatch(l1), "mac");
        TextAssert.Lacks(run.Err, Changed);
        Assert.Equal(before, f.RulesBytes);
    }

    [LinuxFact]
    public void Concurrent_Removed()
    {
        using var f = new AddFixture();
        var (l1, l2, _) = Clone(f);
        f.Terminal.OnRead = () => f.Rules.WithFile("{}"); // another run removed the old entry after the prompt
        f.Terminal.Answer(Url);
        Refused(f.Move(l1, l2), ExtractAttachRule.RulesChangedText, "removed");
        Assert.Equal("{}", Encoding.UTF8.GetString(f.RulesBytes!));
    }

    [LinuxFact]
    public void EchoPipe()
    {
        using var f = new AddFixture();
        var (l1, l2, _) = Clone(f);
        var before = f.RulesBytes;
        string[] full = ["extract", "rule", "move", "attach-setting", l1, l2];
        var console = new FakeConsole("v\n");
        var exit = CliRunner.Run(f.Scan.Machine.Context(console, full), full);
        Assert.Equal(1, exit);
        TextAssert.Has(console.ErrorText, ExtractAttachRule.CancelText);
        Assert.Equal(0, console.Reads);
        Assert.Equal(before, f.RulesBytes);
    }

    /// <summary>
    /// The design's "a clone moved", steps 1-4 (MiMo r1 F10), one ordered test: a clone with an entry at L1, attached by
    /// a run; the clone moved to L2.
    /// </summary>
    [LinuxFact]
    public void CloneMoved_Scenario()
    {
        // 1. Before any run at L2: rule move keeps the label and the next run attaches.
        using (var f = new AddFixture())
        {
            var (l1, l2, entry) = Clone(f);
            Assert.Equal(0, f.Scan.Run(f.Root + "/a/a.yaml").Exit);
            f.Terminal.Answer(Url);
            Assert.Equal(0, f.Move(l1, l2).Exit);
            TextAssert.Has(f.Scan.Run(f.Root + "/b/a.yaml").Out, AttachRunTests.AttachedLine);
            Assert.All(AttachRunTests.History(f.Scan, "a-token", "token_url"), h => Assert.Equal("extract:" + entry.Id, h.GetProperty("by").GetString()));
        }
        // 1, the other way: rule add at L2 plus the field handed over to extract:<new id> before the run, which attaches. The
        // handover is field unset, then field set --by: a field set of the value the field already holds changes nothing
        // ("unchanged: they already are as given"), so its label stays extract:<old id> and the run keeps it (field-kept).
        using (var f = new AddFixture())
        {
            var (_, l2, entry) = Clone(f);
            Assert.Equal(0, f.Scan.Run(f.Root + "/a/a.yaml").Exit);
            f.Terminal.Answer(Url);
            Assert.Equal(0, f.Add(l2).Exit);
            var newId = f.Entries().Single(e => e.Location == l2).Id;
            Assert.NotEqual(entry.Id, newId);
            f.Scan.Machine.Ok("", "field", "unset", "a-token", "token_url");
            f.Scan.Machine.Ok("", "field", "set", "a-token", "token_url=" + Url, "--by", "extract:" + newId);
            var run = f.Scan.Run(f.Root + "/b/a.yaml");
            TextAssert.Has(run.Out, AttachRunTests.AttachedLine);
            TextAssert.Lacks(run.Out, "tswap keeps it");
        }
        // 2. After a run stored the value at L2: rule add and rule move refuse with the marker text; take-back, then step 1.
        using (var f = new AddFixture())
        {
            var (l1, l2, entry) = Clone(f);
            // Before brief B5b (#557) a run with no entry at L2 stored the value as a-token_url; a vault holding it under that
            // name (what such a run left) gives that state now (rule F).
            f.Scan.Machine.Ok(Url, "ingest", "a-token_url");
            Assert.Equal(0, f.Scan.Run(f.Root + "/b/a.yaml").Exit); // stored as a-token_url
            Assert.Contains("a-token_url", AttachRunTests.Names(f.Scan));
            f.Terminal.Answer(Url);
            Refused(f.Add(l2), AttachLocationRead.MarkerRefusal(l2), "step 2 add");
            f.Terminal.Answer(Url);
            Refused(f.Move(l1, l2), AttachLocationRead.MarkerRefusal(l2), "step 2 move");
            // 4, first half: a field set of the stored value before the take-back is refused (FieldSecretCheck).
            var set = f.Scan.Machine.Run("", "field", "set", "a-token", "token_url=" + Url, "--by", "extract:" + entry.Id);
            Assert.NotEqual(0, set.Exit);
            TakeBack(f, "b/a.yaml");
            f.Terminal.Answer(Url);
            Assert.Equal(0, f.Move(l1, l2).Exit);
            TextAssert.Has(f.Scan.Run(f.Root + "/b/a.yaml").Out, AttachRunTests.AttachedLine);
        }
        // 3. rule add at L2 without the handover (the field held by extract:<old id>): the next run gives field-kept once.
        // Brief B5b (#557), item 1: the reverted setting stays in the file, not stored, so a later run gives field-kept again.
        using (var f = new AddFixture())
        {
            var (_, l2, entry) = Clone(f);
            Assert.Equal(0, f.Scan.Run(f.Root + "/a/a.yaml").Exit);
            f.Terminal.Answer(Url);
            Assert.Equal(0, f.Add(l2).Exit);
            var first = f.Scan.Run(f.Root + "/b/a.yaml");
            Assert.Equal(1, Count(first.Out, $"another label (extract:{entry.Id})"));
            Assert.DoesNotContain("a-token_url", AttachRunTests.Names(f.Scan));
            var later = f.Scan.Run(f.Root + "/b/a.yaml");
            Assert.Equal(1, Count(later.Out, "tswap keeps it"));
            TextAssert.Lacks(later.Out, "a-token_url (new)");
        }
        // 4, second half: field unset instead of the handover: the delete marker is kept, field-kept as in 3.
        using (var f = new AddFixture())
        {
            var (_, l2, _) = Clone(f);
            Assert.Equal(0, f.Scan.Run(f.Root + "/a/a.yaml").Exit);
            f.Scan.Machine.Ok("", "field", "unset", "a-token", "token_url");
            f.Terminal.Answer(Url);
            Assert.Equal(0, f.Add(l2).Exit);
            var run = f.Scan.Run(f.Root + "/b/a.yaml");
            Assert.Equal(1, Count(run.Out, "another label (none)"));
            Assert.Null(AttachRunTests.Field(f.Scan, "a-token", "token_url"));
        }
    }

    private static int Count(string text, string part) => text.Split(part).Length - 1;

    /// <summary>The design's take-back: get the stored value, put it back in the file, delete the secret.</summary>
    private static void TakeBack(AddFixture f, string relative)
    {
        var value = f.Scan.Machine.Get("a-token_url");
        var path = Path.Combine(f.Root, relative);
        var text = File.ReadAllText(path);
        var line = text.Split('\n').Single(l => l.StartsWith("token_url:", StringComparison.Ordinal));
        File.WriteAllText(path, text.Replace(line, "token_url: " + value, StringComparison.Ordinal));
        f.Scan.Machine.Ok("", "delete", "a-token_url");
    }
}
