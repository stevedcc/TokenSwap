using System.Text;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Agent;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief T72b (#171), Task 8: <see cref="ReportTemplates.StderrLines"/> and <see cref="ReportTemplates.ExceptionLines"/> are
/// pinned copies; each template is produced here through its real code path, and neither list holds a template no path
/// produced.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public class StderrTemplatesTests
{
    private static HashSet<string> Expected(IEnumerable<string> list) => list.Select(TemplateForm.Template).ToHashSet();

    private static void Marked(Action body)
    {
        OutputRedaction.MarkForTests = true;
        try
        {
            body();
        }
        finally
        {
            OutputRedaction.MarkForTests = false;
        }
    }

    [UnixFact]
    public void StderrLines_EachProduced_NoneExtra()
    {
        var produced = new HashSet<string>();
        void Add(string line) => produced.Add(TemplateForm.Of(line));
        Marked(() =>
        {
            foreach (var platform in new[] { ProcessHardening.Platform.Linux, ProcessHardening.Platform.MacOs, ProcessHardening.Platform.Windows })
                ProcessHardening.HardenExtract(Add, new(() => false, () => false, () => false, () => false), platform);

            using (var m = new FleetMachine("stderr-mount"))
            using (new RulesSeams(RulesSeams.Fake(new FakeRulesFileSystem()), new FakeNamespaceCalls { MountInode = 1 }))
                foreach (var line in ExtractTestText.Run(m, "extract", "rule", "list").Err.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                    Add(line);

            DetectionRulesFile.Validate(Encoding.UTF8.GetBytes("{\"key_words\": [\"password\", \"zz\", \"zz\"]}"), "/etc/x.json", true, Add);

            foreach (var fake in new[]
            {
                new FakeNamespaceCalls { OpenErrno = 38 }, FakeNamespaceCalls.ForeignUser(), new FakeNamespaceCalls { MountInode = 1 },
                new FakeNamespaceCalls { UserIoctlErrno = 1 },
            })
            {
                using var _ = new RulesSeams(RulesSeams.Fake(new FakeRulesFileSystem().WithFile("{}")), fake);
                DetectionRulesFile.LoadOperator(Add);
            }

            foreach (var (row, _) in FileFailureRows())
            {
                var fs = new FakeRulesFileSystem().WithFile("{}");
                row(fs);
                using var _ = new RulesSeams(RulesSeams.Fake(fs));
                DetectionRulesFile.LoadOperator(Add);
            }

            // PR #530 r1 (input only): the withheld line, from a held conflict line and a record that can't be read.
            using (var f = new ScanFixture())
            {
                ExtractVaultTests.SetAsideOn(f, "held-name", aside: "held-aside-value", current: "held-current-value", fold: false);
                f.Machine.Ok("other-Zq9-value", "ingest", "other");
                var other = RecordVaultTestSupport.RecordFile(f.Machine, f.VaultKey, "other");
                File.WriteAllBytes(other, File.ReadAllBytes(other)[..10]);
                f.Write("a.yaml", "x: 1\n");
                foreach (var line in f.Run("--dry-run", "a.yaml").Err.Split('\n', StringSplitOptions.RemoveEmptyEntries).Where(l => l.Contains("withheld")))
                    Add(line);
            }

            // Brief B5d (#557), decision 6: the prompt's lines, from a terminal that answers badly once, then nothing.
            using (var f = new ScanFixture())
            {
                f.Write("a.yaml", ConvertTests.Chart);
                foreach (var line in f.RunOn(new FakeConsole("x\n\n") { IsInputRedirected = false }, "a.yaml").Err
                             .Split('\n', StringSplitOptions.RemoveEmptyEntries))
                    Add(line);
            }

            // Brief B3a (input only): the after-commit line, from a writer whose dispose fails after the commit.
            using (var f = new ScanFixture())
            using (FakeVaultWriter.Arm(w => new FakeVaultWriter(w) { OnDispose = () => new IOException("x") }))
            {
                f.Write("a.yaml", "password: Zq9-partial\n");
                foreach (var line in f.Run("a.yaml").Err.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                    Add(line);
            }
        });
        Assert.Equal(Expected(ReportTemplates.StderrLines).Order(), produced.Order());
    }

    /// <summary>One set-up per D9 trust phrase.</summary>
    private static IEnumerable<(Action<FakeRulesFileSystem>, string)> FileFailureRows()
    {
        yield return (fs => fs.Entries["/etc"] = fs.Entries["/etc"] with { Type = ExtractEntryType.Symlink }, "link");
        yield return (fs => fs.Entries["/etc"] = fs.Entries["/etc"] with { Uid = 1000 }, "owner");
        yield return (fs => fs.Entries["/etc"] = fs.Entries["/etc"] with { Mode = (UnixFileMode)0x1FF }, "writable");
        yield return (fs => fs.Entries.Remove("/etc"), "checked");
        yield return (fs => fs.OpenErrno = OperatingSystem.IsMacOS() ? 62 : 40, "regular");
        yield return (fs => fs.OpenErrno = 13, "opened");
        yield return (fs => fs.ReadFails = true, "read");
        yield return (fs => fs.RealPathErrno = 13, "resolved");
        yield return (fs => fs.CanOpen = false, "unknown-flags");
    }

    [UnixFact]
    public void ExceptionLines_EachProduced_NoneExtra()
    {
        var produced = new HashSet<string>();
        void Add(string message) => produced.Add(TemplateForm.Exception(message));
        Marked(() =>
        {
            // The rule commands: Task 5's shared rows.
            foreach (var row in ExtractRuleCommandTests.ExceptionRowList)
            {
                if (row.NeedsUnprivileged && Environment.IsPrivilegedProcess)
                    continue;
                using var f = new RuleFixture();
                try
                {
                    row.Setup?.Invoke(f);
                    var (error, _, _) = f.Dispatch(row.Args);
                    Add(error!.Message);
                }
                finally
                {
                    ExtractRuleCommandTests.Held?.Dispose();
                    ExtractRuleCommandTests.Held = null;
                }
            }

            // D9's validation messages: the shared rows.
            foreach (var data in DetectionRulesFileTests.ValidationRows())
            {
                var (row, json, operatorFile) = ((string)data[0], (string)data[1], (bool)data[2]);
                var bytes = row == "not-utf8" ? [0x7B, 0xFF, 0x7D] : Encoding.UTF8.GetBytes(json);
                Add(DetectionRulesFile.Validate(bytes, "/etc/x.json", operatorFile, _ => { }).Error!);
            }
            Add(DetectionRulesFile.Validate(Encoding.UTF8.GetBytes("{\"attach_settings\": [{\"id\": \"0123456789abcdef\"}]}"), "/etc/x.json", true,
                _ => { }).Error!);

            // D1, D2, D12 through the scan.
            using (var f = new ScanFixture())
            {
                f.Write("a.yaml", "k: v\n");
                TswapException? Dispatch(params string[] args) => DispatchOn(new FakeConsole(""), args);
                TswapException? DispatchOn(FakeConsole console, params string[] args)
                {
                    using var _ = new RulesSeams(RulesSeams.Fake(f.Rules), f.Calls);
                    string[] full = ["extract", .. args];
                    try
                    {
                        CommandRegistry.Dispatch(f.Machine.Context(console, full) with { ElevationLookup = () => f.Privileged }, full);
                        return null;
                    }
                    catch (TswapException ex)
                    {
                        return ex;
                    }
                }
                // Brief B3a (input only, controller 2026-12-07): DryRunOnly is gone; one producer per new exception text, each
                // through a seam.
                f.Write("p.yaml", "password: Zq9-producer\n");
                TswapCore.Extract.ExtractPlan.FillForTests = (_, _, _) => throw new InvalidOperationException("x");
                try
                {
                    Add(Dispatch("--dry-run", "p.yaml")!.Message);
                }
                finally
                {
                    TswapCore.Extract.ExtractPlan.FillForTests = null;
                }
                using (FakeVaultWriter.Arm(w => new FakeVaultWriter(w) { OnSetValue = () => new IOException("x") }))
                    Add(Dispatch("p.yaml")!.Message);
                using (FakeVaultWriter.Arm(w => new FakeVaultWriter(w) { OnCommit = () => new IOException("x") }))
                    Add(Dispatch("p.yaml")!.Message);
                ExtractWrite.BeforeOpenForTests = () => f.Machine.Ok("Zq9-appeared", "ingest", "p-password");
                try
                {
                    Add(Dispatch("p.yaml")!.Message);
                }
                finally
                {
                    ExtractWrite.BeforeOpenForTests = null;
                }
                Add(Dispatch("--dry-run", "--prefix", "!!", "a.yaml")!.Message);
                // Brief B5d (#557), decision 2: --convert's errors, each through the command.
                Add(Dispatch("--dry-run", "--convert", "x", "a.yaml")!.Message);
                Add(Dispatch("--dry-run", "--convert", "s-aaaa /x", "a.yaml")!.Message);
                Add(Dispatch("--dry-run", "--convert", "/x", "a.yaml")!.Message);
                Add(Dispatch("--dry-run", "--convert", "all", "--convert", "s-aaaa", "a.yaml")!.Message);
                Add(Dispatch("--dry-run", "--convert", "s-aaaa", "a.yaml")!.Message);
                // Brief B5d (#557), decision 3: a full location's refusals.
                f.Write("r.yaml", "flag: true\ntoken: \"\"  # tswap: s1\n");
                f.Write("r.json", "{\"note\": \"\\ud800\"}");
                f.Write("c.yaml", ConvertTests.EnvChart);
                // Brief B6c (#580), item 3: a Kubernetes manifest's kind.
                f.Write("k.yaml", "apiVersion: v1\nkind: Secret\n");
                foreach (var (file, part) in new[]
                {
                    ("r.yaml", "nosuch@1"), ("r.yaml", "token@1"), ("r.yaml", "flag@1"), ("r.json", "note@1"), ("k.yaml", "kind@1"),
                    ("c.yaml", "services.app.environment[1]@1"), ("c.yaml", "services.app.environment[2]@1"),
                    ("c.yaml", "services.app.environment[0]@1"),
                })
                    Add(Dispatch("--dry-run", "--convert", f.Root + "/" + file + "#" + part, file)!.Message);
                // Brief B5d (#557), decision 6: the prompt's errors (two bad answers; a file changed while choosing).
                f.Write("s.yaml", ConvertTests.Chart);
                Add(DispatchOn(new FakeConsole("x\ny\n") { IsInputRedirected = false }, "s.yaml")!.Message);
                ExtractCommand.AfterPromptForTests = () => File.WriteAllText(Path.Combine(f.Root, "s.yaml"), "mode: fast\n");
                try
                {
                    Add(DispatchOn(new FakeConsole("all\n") { IsInputRedirected = false }, "s.yaml")!.Message);
                }
                finally
                {
                    ExtractCommand.AfterPromptForTests = null;
                }
                Add(Dispatch("--dry-run")!.Message);
                Add(Dispatch("--dry-run", "nosuch.yaml")!.Message);
                ExtractCommand.FileFactsForTests = new ThrowingFacts();
                try
                {
                    Add(Dispatch("--dry-run", "a.yaml")!.Message);
                }
                finally
                {
                    ExtractCommand.FileFactsForTests = null;
                }
                f.Privileged = true;
                Add(Dispatch("--dry-run", "a.yaml")!.Message);
            }

            // The repository file's symlink refusal.
            var root = Directory.CreateTempSubdirectory("tswap-stderr-").FullName;
            try
            {
                Directory.CreateDirectory(Path.Combine(root, ".tswap"));
                File.WriteAllText(Path.Combine(root, "real.json"), "{}");
                File.CreateSymbolicLink(DetectionRulesFile.RepositoryPath(root), Path.Combine(root, "real.json"));
                Add(Assert.Throws<TswapException>(() => DetectionRulesFile.LoadRepository(root, _ => { })).Message);
            }
            finally
            {
                Directory.Delete(root, true);
            }
        });
        var expected = Expected(ReportTemplates.ExceptionLines);
        Assert.Equal(expected.Order(), produced.Order());
    }

    private sealed class ThrowingFacts : IExtractFileFacts
    {
        public long? LinkCount(string path) => throw new InvalidOperationException();
        public uint? Owner(string path) => throw new InvalidOperationException();
        public uint EffectiveUid => 0;
        public UnixFileMode? Mode(string path) => throw new InvalidOperationException();
        public bool IsReadOnlyAttribute(string path) => throw new InvalidOperationException();
        public bool IsLink(string path) => throw new InvalidOperationException();
        public ExtractEntryType? EntryType(string path) => throw new InvalidOperationException();
        public string? RealPath(string path) => throw new InvalidOperationException();
        public Stream OpenRead(string path) => throw new InvalidOperationException();
    }
}
