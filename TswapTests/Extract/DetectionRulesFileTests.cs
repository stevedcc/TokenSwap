using System.Text;
using TswapCore.Agent;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Sets <see cref="DetectionRulesFile.Location"/> and <see cref="NamespaceProbe.Calls"/>, and puts both back on dispose.</summary>
internal sealed class RulesSeams : IDisposable
{
    private readonly RulesLocation _location = DetectionRulesFile.Location;
    private readonly INamespaceCalls _calls = NamespaceProbe.Calls;

    public RulesSeams(RulesLocation location, INamespaceCalls? calls = null)
    {
        DetectionRulesFile.Location = location;
        NamespaceProbe.Calls = calls ?? FakeNamespaceCalls.Proved();
    }

    public static RulesLocation Fake(FakeRulesFileSystem fs, ProcessHardening.Platform platform = ProcessHardening.Platform.Linux) =>
        new(FakeRulesFileSystem.RulesPath, fs, platform, new HashSet<uint> { 0 }, "/");

    public void Dispose()
    {
        DetectionRulesFile.Location = _location;
        NamespaceProbe.Calls = _calls;
    }
}

/// <summary>Brief T72b (#171), Task 5: D9's rule files: validation, trust checks and load, over a fake file system.</summary>
[Collection(StaticSeamCollection.Name)]
public class DetectionRulesFileTests
{
    private const string P = FakeRulesFileSystem.RulesPath;
    private const string Id = "0123456789abcdef";
    private const string Id2 = "fedcba9876543210";
    private static readonly string Mac = new('a', 64);

    private static string Entry(string id, string location) => $"{{\"id\": \"{id}\", \"location\": \"{location}\", \"value_mac\": \"{Mac}\"}}";

    /// <summary>D9's validation table, one row per message: the file's text, whether it is the operator file, and the message after the path.</summary>
    public static TheoryData<string, string, bool, string> ValidationRows() => new()
    {
        { "too-large", "{\"key_words\": [\"" + new string('a', 65_536) + "\"]}", true, "larger than 64 KiB." },
        { "not-json-line", "{\"key_words\": [tru", true, "not valid JSON (line 1)." },
        { "not-json-line-2", "{\n\"key_words\": [}", true, "not valid JSON (line 2)." },
        { "not-utf8", "\u0001", true, "not valid JSON." },
        { "comment", "{\"key_words\": [] // x\n}", true, "not valid JSON (line 1)." },
        { "trailing-comma", "{\"key_words\": [\"a\",]}", true, "not valid JSON (line 1)." },
        { "top-level", "[]", true, "the top level must be a JSON object." },
        { "twice", "{\"key_words\": [], \"key_words\": []}", true, "'key_words' appears twice." },
        { "unknown", "{\"key_words\": [], \"nope\": []}", true, "'property 2' isn't one of key_words, value_prefixes, exclude_keys, exclude_paths, attach_settings, attach_ptrace_check, attach_allow_terminals, attach_terminal_variables, attach_terminal_programs." },
        { "repository-other-list", "{\"value_prefixes\": [\"abc\"]}", false, "'value_prefixes' isn't allowed here; value prefixes and exclusions go in tswap's own rules (sudo tswap extract rule add …)." },
        { "repository-unknown", "{\"nope\": []}", false, "'property 1' isn't allowed here; value prefixes and exclusions go in tswap's own rules (sudo tswap extract rule add …)." },
        { "not-a-list", "{\"key_words\": \"a\"}", true, "'key_words' must be a list." },
        { "not-a-string", "{\"exclude_keys\": [1]}", true, "'exclude_keys'[0] isn't a string." },
        { "empty", "{\"exclude_paths\": [\"a\", \"\"]}", true, "'exclude_paths'[1] is empty." },
        { "words", "{\"key_words\": [\"Upper\"]}", true, "'key_words'[0] " + DetectionRulesFile.WordsRule },
        { "three-words", "{\"exclude_keys\": [\"a b c\"]}", true, "'exclude_keys'[0] " + DetectionRulesFile.WordsRule },
        { "mixed-word", "{\"key_words\": [\"a1\"]}", true, "'key_words'[0] " + DetectionRulesFile.WordsRule },
        { "two-spaces", "{\"key_words\": [\"a  b\"]}", true, "'key_words'[0] " + DetectionRulesFile.WordsRule },
        { "prefix-short", "{\"value_prefixes\": [\"ab\"]}", true, "'value_prefixes'[0] " + DetectionRulesFile.PrefixRule },
        { "prefix-space", "{\"value_prefixes\": [\"ab c\"]}", true, "'value_prefixes'[0] " + DetectionRulesFile.PrefixRule },
        { "prefix-long", "{\"value_prefixes\": [\"" + new string('a', 33) + "\"]}", true, "'value_prefixes'[0] " + DetectionRulesFile.PrefixRule },
        { "path-leading-slash", "{\"exclude_paths\": [\"/a\"]}", true, "'exclude_paths'[0] " + DetectionRulesFile.PathRule },
        { "path-dotdot", "{\"exclude_paths\": [\"a/../b\"]}", true, "'exclude_paths'[0] " + DetectionRulesFile.PathRule },
        { "path-dot", "{\"exclude_paths\": [\"./a\"]}", true, "'exclude_paths'[0] " + DetectionRulesFile.PathRule },
        { "path-empty-segment", "{\"exclude_paths\": [\"a//b\"]}", true, "'exclude_paths'[0] " + DetectionRulesFile.PathRule },
        { "path-backslash", "{\"exclude_paths\": [\"a\\\\b\"]}", true, "'exclude_paths'[0] " + DetectionRulesFile.PathRule },
        { "path-glob", "{\"exclude_paths\": [\"a/*.yaml\"]}", true, "'exclude_paths'[0] " + DetectionRulesFile.PathRule },
        { "path-inner-glob", "{\"exclude_paths\": [\"a/**/b\"]}", true, "'exclude_paths'[0] " + DetectionRulesFile.PathRule },
        { "path-space", "{\"exclude_paths\": [\"a b\"]}", true, "'exclude_paths'[0] " + DetectionRulesFile.PathRule },
        { "attach-not-object", "{\"attach_settings\": [\"x\"]}", true, "'attach_settings'[0] isn't an object." },
        { "attach-bad-location", "{\"attach_settings\": [" + Entry(Id, "a#k@1") + "]}", true, "'attach_settings'[0] " + AttachEntry.BadFile + "." },
        { "attach-repeat-location", "{\"attach_settings\": [" + Entry(Id, "/a#k@1") + ", " + Entry(Id2, "/a#k@1") + "]}", true, "'attach_settings'[1] repeats the location of [0]." },
        { "attach-repeat-id", "{\"attach_settings\": [" + Entry(Id, "/a#k@1") + ", " + Entry(Id, "/a#j@1") + "]}", true, "'attach_settings'[1] repeats the id of [0]." },
        // Brief B3d (#171), D1: the operator's attach policy (input only: new rows).
        { "ptrace-case", "{\"attach_ptrace_check\": \"Warn\"}", true, "'attach_ptrace_check' " + DetectionRulesFile.PtraceCheckRule },
        { "ptrace-nope", "{\"attach_ptrace_check\": \"nope\"}", true, "'attach_ptrace_check' " + DetectionRulesFile.PtraceCheckRule },
        { "ptrace-space", "{\"attach_ptrace_check\": \"warn \"}", true, "'attach_ptrace_check' " + DetectionRulesFile.PtraceCheckRule },
        { "ptrace-null", "{\"attach_ptrace_check\": null}", true, "'attach_ptrace_check' " + DetectionRulesFile.PtraceCheckRule },
        { "ptrace-number", "{\"attach_ptrace_check\": 1}", true, "'attach_ptrace_check' " + DetectionRulesFile.PtraceCheckRule },
        { "ptrace-list", "{\"attach_ptrace_check\": []}", true, "'attach_ptrace_check' " + DetectionRulesFile.PtraceCheckRule },
        { "allow-not-list", "{\"attach_allow_terminals\": \"kitty\"}", true, "'attach_allow_terminals' must be a list." },
        { "allow-unknown", "{\"attach_allow_terminals\": [\"xterm\"]}", true, "'attach_allow_terminals'[0] " + DetectionRulesFile.TerminalNameRule },
        { "allow-case", "{\"attach_allow_terminals\": [\"Kitty\"]}", true, "'attach_allow_terminals'[0] " + DetectionRulesFile.TerminalNameRule },
        { "allow-space", "{\"attach_allow_terminals\": [\"kitty \"]}", true, "'attach_allow_terminals'[0] " + DetectionRulesFile.TerminalNameRule },
        { "variable-digit", "{\"attach_terminal_variables\": [\"1X\"]}", true, "'attach_terminal_variables'[0] " + DetectionRulesFile.VariableRule },
        { "variable-space", "{\"attach_terminal_variables\": [\"A B\"]}", true, "'attach_terminal_variables'[0] " + DetectionRulesFile.VariableRule },
        { "variable-dash", "{\"attach_terminal_variables\": [\"A-B\"]}", true, "'attach_terminal_variables'[0] " + DetectionRulesFile.VariableRule },
        { "variable-long", "{\"attach_terminal_variables\": [\"" + new string('A', 129) + "\"]}", true, "'attach_terminal_variables'[0] " + DetectionRulesFile.VariableRule },
        { "value-empty", "{\"attach_terminal_variables\": [\"A=\"]}", true, "'attach_terminal_variables'[0] " + DetectionRulesFile.VariableRule },
        { "value-no-name", "{\"attach_terminal_variables\": [\"=b\"]}", true, "'attach_terminal_variables'[0] " + DetectionRulesFile.VariableRule },
        { "value-digit-name", "{\"attach_terminal_variables\": [\"1A=b\"]}", true, "'attach_terminal_variables'[0] " + DetectionRulesFile.VariableRule },
        { "value-space", "{\"attach_terminal_variables\": [\"A=b c\"]}", true, "'attach_terminal_variables'[0] " + DetectionRulesFile.VariableRule },
        { "value-apostrophe", "{\"attach_terminal_variables\": [\"A=b'c\"]}", true, "'attach_terminal_variables'[0] " + DetectionRulesFile.VariableRule },
        { "value-tab", "{\"attach_terminal_variables\": [\"A=b\\tc\"]}", true, "'attach_terminal_variables'[0] " + DetectionRulesFile.VariableRule },
        { "value-non-ascii", "{\"attach_terminal_variables\": [\"A=\\u00e9\"]}", true, "'attach_terminal_variables'[0] " + DetectionRulesFile.VariableRule },
        { "value-long", "{\"attach_terminal_variables\": [\"A=" + new string('b', 129) + "\"]}", true, "'attach_terminal_variables'[0] " + DetectionRulesFile.VariableRule },
        { "program-slash", "{\"attach_terminal_programs\": [\"a/b\"]}", true, "'attach_terminal_programs'[0] " + DetectionRulesFile.ProgramRule },
        { "program-apostrophe", "{\"attach_terminal_programs\": [\"a'b\"]}", true, "'attach_terminal_programs'[0] " + DetectionRulesFile.ProgramRule },
        { "program-leading-space", "{\"attach_terminal_programs\": [\" foot\"]}", true, "'attach_terminal_programs'[0] " + DetectionRulesFile.ProgramRule },
        { "program-trailing-space", "{\"attach_terminal_programs\": [\"foot \"]}", true, "'attach_terminal_programs'[0] " + DetectionRulesFile.ProgramRule },
        { "program-long", "{\"attach_terminal_programs\": [\"" + new string('f', 16) + "\"]}", true, "'attach_terminal_programs'[0] " + DetectionRulesFile.ProgramRule },
        { "program-non-ascii", "{\"attach_terminal_programs\": [\"fo\\u00f6t\"]}", true, "'attach_terminal_programs'[0] " + DetectionRulesFile.ProgramRule },
        { "allow-not-string", "{\"attach_allow_terminals\": [1]}", true, "'attach_allow_terminals'[0] isn't a string." },
        { "allow-empty", "{\"attach_allow_terminals\": [\"\"]}", true, "'attach_allow_terminals'[0] is empty." },
        { "variable-not-string", "{\"attach_terminal_variables\": [1]}", true, "'attach_terminal_variables'[0] isn't a string." },
        { "variable-empty", "{\"attach_terminal_variables\": [\"\"]}", true, "'attach_terminal_variables'[0] is empty." },
        { "program-not-string", "{\"attach_terminal_programs\": [1]}", true, "'attach_terminal_programs'[0] isn't a string." },
        { "program-empty", "{\"attach_terminal_programs\": [\"\"]}", true, "'attach_terminal_programs'[0] is empty." },
        { "repository-ptrace", "{\"attach_ptrace_check\": \"warn\"}", false, "'attach_ptrace_check' isn't allowed here; value prefixes and exclusions go in tswap's own rules (sudo tswap extract rule add …)." },
        { "repository-allow", "{\"attach_allow_terminals\": [\"kitty\"]}", false, "'attach_allow_terminals' isn't allowed here; value prefixes and exclusions go in tswap's own rules (sudo tswap extract rule add …)." },
        { "repository-variables", "{\"attach_terminal_variables\": [\"X\"]}", false, "'attach_terminal_variables' isn't allowed here; value prefixes and exclusions go in tswap's own rules (sudo tswap extract rule add …)." },
        { "repository-programs", "{\"attach_terminal_programs\": [\"foot\"]}", false, "'attach_terminal_programs' isn't allowed here; value prefixes and exclusions go in tswap's own rules (sudo tswap extract rule add …)." },
    };

    [Theory]
    [MemberData(nameof(ValidationRows))]
    public void Validation(string row, string json, bool operatorFile, string message)
    {
        var bytes = row == "not-utf8" ? [0x7B, 0xFF, 0x7D] : Encoding.UTF8.GetBytes(json);
        var path = operatorFile ? P : "/repo/.tswap/detection.json";
        var (content, error) = DetectionRulesFile.Validate(bytes, path, operatorFile, _ => { });
        Assert.Null(content);
        Assert.Equal($"{path}: {message}", error);
    }

    [Fact]
    public void Validation_DuplicatesAndBuiltInWords_WarnAndLoad()
    {
        var warnings = new List<string>();
        var (content, error) = DetectionRulesFile.Validate(
            Encoding.UTF8.GetBytes("{\"key_words\": [\"zz\", \"password\", \"zz\"], \"exclude_keys\": [\"a\", \"a\"]}"), P, true, warnings.Add);
        Assert.Null(error);
        Assert.Equal(["zz", "password"], content!.KeyWords);
        Assert.Equal(["a"], content.ExcludeKeys);
        Assert.Equal([
            $"Warning: {P}: 'key_words'[1] is built in already.",
            $"Warning: {P}: 'key_words'[2] repeats 'key_words'[0]; it counts once.",
            $"Warning: {P}: 'exclude_keys'[1] repeats 'exclude_keys'[0]; it counts once.",
        ], warnings);
    }

    [Fact]
    public void Validation_ABom_Loads()
    {
        var (content, error) = DetectionRulesFile.Validate([0xEF, 0xBB, 0xBF, .. "{\"key_words\": [\"zz\"]}"u8], P, true, _ => { });
        Assert.Null(error);
        Assert.Equal(["zz"], content!.KeyWords);
    }

    // ---------------------------------------------------------------- the trust checks and the load

    private static (OperatorRules Rules, List<string> Warnings) Load(FakeRulesFileSystem fs)
    {
        using var _ = new RulesSeams(RulesSeams.Fake(fs));
        var warnings = new List<string>();
        return (DetectionRulesFile.LoadOperator(warnings.Add), warnings);
    }

    private static string Ignored(string real, string reason) => DetectionRulesFile.IgnoredWarning(real, reason);

    [Fact]
    public void RootsFolders_AndRootsFile_Apply()
    {
        var (rules, warnings) = Load(new FakeRulesFileSystem().WithFile("{\"value_prefixes\": [\"acme_\"]}"));
        Assert.Equal(OperatorRulesStatus.Applied, rules.Status);
        Assert.Equal(["acme_"], rules.Content.ValuePrefixes);
        Assert.Empty(warnings);
    }

    [Fact]
    public void Missing_IsNone_Silently()
    {
        var (rules, warnings) = Load(new FakeRulesFileSystem());
        Assert.Equal(OperatorRulesStatus.None, rules.Status);
        Assert.Empty(warnings);
    }

    [Fact]
    public void EtcALinkToPrivateEtc_BothRoots_Applies()
    {
        var fs = new FakeRulesFileSystem();
        fs.Entries["/private"] = fs.Entries["/etc"];
        fs.Entries["/private/etc"] = fs.Entries["/etc"];
        fs.Entries["/private/etc/tswap"] = fs.Entries["/etc"];
        fs.WithFile("{}", "/private/etc/tswap/detection-rules.json");
        fs.Links["/etc"] = "/private/etc";
        Assert.Equal(OperatorRulesStatus.Applied, Load(fs).Rules.Status);
    }

    public static TheoryData<string, string> FolderFailures() => new()
    {
        { "link", "is a symbolic link" },
        { "owner", "is not owned by root" },
        { "group", "is writable by its group or others" },
        { "other", "is writable by its group or others" },
        { "not-a-folder", "can't be checked" },
        { "unchecked", "can't be checked" },
    };

    [Theory]
    [MemberData(nameof(FolderFailures))]
    public void AFolderAbove_Fails(string row, string reason)
    {
        var fs = new FakeRulesFileSystem().WithFile("{}");
        var folder = fs.Entries["/etc"];
        fs.Entries["/etc"] = row switch
        {
            "link" => folder with { Type = ExtractEntryType.Symlink },
            "owner" => folder with { Uid = 1000 },
            "group" => folder with { Mode = folder.Mode | UnixFileMode.GroupWrite },
            "other" => folder with { Mode = folder.Mode | UnixFileMode.OtherWrite },
            "not-a-folder" => folder with { Type = ExtractEntryType.Other },
            _ => folder,
        };
        if (row == "unchecked")
            fs.Entries.Remove("/etc");
        var (rules, warnings) = Load(fs);
        Assert.Equal(OperatorRulesStatus.Ignored, rules.Status);
        Assert.Equal($"/etc {reason}", rules.Reason);
        Assert.Equal([Ignored(P, $"/etc {reason}")], warnings);
    }

    public static TheoryData<string, string> FileFailures() => new()
    {
        { "link", "isn't a regular file" },
        { "owner", "is not owned by root" },
        { "group", "is writable by its group or others" },
        { "other", "is writable by its group or others" },
        { "fifo", "isn't a regular file" },
        { "open", "can't be opened" },
        { "read", "can't be read" },
        { "resolve", "can't be resolved" },
    };

    [Theory]
    [MemberData(nameof(FileFailures))]
    public void TheFile_Fails(string row, string reason)
    {
        var fs = new FakeRulesFileSystem().WithFile("{}");
        var stat = fs.Entries[P];
        switch (row)
        {
            case "link": fs.OpenErrno = OperatingSystem.IsMacOS() ? 62 : 40; break;
            case "owner": fs.OpenedStat = stat with { Uid = 1000 }; break;
            case "group": fs.OpenedStat = stat with { Mode = stat.Mode | UnixFileMode.GroupWrite }; break;
            case "other": fs.OpenedStat = stat with { Mode = stat.Mode | UnixFileMode.OtherWrite }; break;
            case "fifo": fs.OpenedStat = stat with { Type = ExtractEntryType.Other }; break;
            case "open": fs.OpenErrno = 13; break;
            case "read": fs.ReadFails = true; break;
            case "resolve": fs.RealPathErrno = 13; break;
        }
        var (rules, warnings) = Load(fs);
        Assert.Equal(OperatorRulesStatus.Ignored, rules.Status);
        Assert.Equal($"{P} {reason}", rules.Reason);
        Assert.Equal([Ignored(P, $"{P} {reason}")], warnings);
    }

    [Fact]
    public void AnInvalidOperatorFile_IsInvalid()
    {
        var (rules, _) = Load(new FakeRulesFileSystem().WithFile("[]"));
        Assert.Equal($"{P}: the top level must be a JSON object.", rules.Invalid);
    }

    [Fact]
    public void Windows_ReadsNothing()
    {
        var fs = new FakeRulesFileSystem().WithFile("{}");
        using var _ = new RulesSeams(RulesSeams.Fake(fs, ProcessHardening.Platform.Windows));
        var rules = DetectionRulesFile.LoadOperator(_ => { });
        Assert.Equal((OperatorRulesStatus.Unsupported, "not supported on Windows"), (rules.Status, rules.Reason));
        Assert.Empty(fs.Asked);
    }

    [Fact]
    public void Unproved_NeverOpensTheFile()
    {
        var fs = new FakeRulesFileSystem().WithFile("{}");
        using var _ = new RulesSeams(RulesSeams.Fake(fs), FakeNamespaceCalls.ForeignUser());
        var warnings = new List<string>();
        var rules = DetectionRulesFile.LoadOperator(warnings.Add);
        Assert.Equal((OperatorRulesStatus.Unverified, NamespaceProbe.UserReason), (rules.Status, rules.Reason));
        Assert.Equal([DetectionRulesFile.NotAppliedWarning(NamespaceProbe.UserReason)], warnings);
        Assert.Empty(fs.Asked);
    }

    [Fact]
    public void AStaleTemporary_IsReaped_OnEveryHost()
    {
        // GLM r3 M-3: the fake lists a folder's files by POSIX paths, so the reap runs on the Windows leg too.
        var fs = new FakeRulesFileSystem().WithFile("{}");
        fs.WithFile("x", "/etc/tswap/.detection-rules.json.0123abcd.tmp");
        using var _ = new RulesSeams(RulesSeams.Fake(fs));
        DetectionRulesFile.Change(DetectionRulesFile.KeyWordsList, "zz", add: true, _ => { });
        Assert.DoesNotContain("/etc/tswap/.detection-rules.json.0123abcd.tmp", fs.Entries.Keys);
    }

    [Fact]
    public void PosixDirectory_Rows()
    {
        // GLM r3 M-5.
        Assert.Null(DetectionRulesFile.PosixDirectory("/"));
        Assert.Null(DetectionRulesFile.PosixDirectory("//"));
        Assert.Equal("/", DetectionRulesFile.PosixDirectory("/x/"));
        Assert.Equal("/", DetectionRulesFile.PosixDirectory("/x"));
        Assert.Equal("/etc", DetectionRulesFile.PosixDirectory("/etc/tswap"));
        Assert.Null(DetectionRulesFile.PosixDirectory("x"));
        Assert.Null(DetectionRulesFile.PosixDirectory(""));
    }

    [Fact]
    public void TheWrite_FsyncsAfterTheChmod_BeforeTheRename()
    {
        // PR #521 review r2 (MiMo minor 5): a crash can't keep the rename and lose the 0644.
        var fs = new FakeRulesFileSystem().WithFile("{}");
        using var _ = new RulesSeams(RulesSeams.Fake(fs));
        DetectionRulesFile.Change(DetectionRulesFile.KeyWordsList, "zz", add: true, _ => { });
        var ops = fs.Ops.Where(o => o.EndsWith(".tmp", StringComparison.Ordinal)).Select(o => o.Split(' ')[0]).ToList();
        Assert.Equal(["create", "chmod", "fsync", "rename"], ops);
    }

    // ---------------------------------------------------------------- the repository file

    [UnixFact]
    public void ASymlinkedRepositoryFile_Refuses()
    {
        var root = Directory.CreateTempSubdirectory("tswap-repo-").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(root, ".tswap"));
            var real = Path.Combine(root, "real.json");
            File.WriteAllText(real, "{\"key_words\": []}");
            File.CreateSymbolicLink(DetectionRulesFile.RepositoryPath(root), real);
            var (_, error) = DetectionRulesFile.TryLoadRepository(root, _ => { });
            Assert.Equal($"{DetectionRulesFile.RepositoryPath(root)} is a symlink; detection.json must be a regular file.", error);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    /// <summary>A FleetMachine whose current folder is a work tree holding <paramref name="repositoryJson"/>.</summary>
    internal static (FleetMachine Machine, string Root) WorkTree(string? repositoryJson)
    {
        var m = new FleetMachine("rules");
        var root = Path.Combine(m.Dir, "repo");
        Directory.CreateDirectory(Path.Combine(root, ".git"));
        if (repositoryJson is not null)
        {
            Directory.CreateDirectory(Path.Combine(root, ".tswap"));
            File.WriteAllText(DetectionRulesFile.RepositoryPath(root), repositoryJson);
        }
        m.CurrentDirectory = () => root;
        return (m, root);
    }

    [Fact]
    public void RuleList_APoisonedRepositoryFile_PrintsNoInputText()
    {
        var (m, root) = WorkTree("{\"key_words\": [tru SECRET-IN-FILE");
        using var _ = m;
        using var seams = new RulesSeams(RulesSeams.Fake(new FakeRulesFileSystem()));
        var (exit, stdout, stderr) = ExtractTestText.Run(m, "extract", "rule", "list");
        Assert.Equal(0, exit);
        Assert.Contains($"Repository file: (invalid: {DetectionRulesFile.RepositoryPath(root)}: not valid JSON (line 1).)", stdout);
        Assert.DoesNotContain("SECRET-IN-FILE", stdout + stderr);
    }

    [Fact]
    public void RulesFile_AHostilePropertyName_IsNeverPrinted()
    {
        var token = "ghp_" + DetectionTests.Rest36;
        foreach (var json in new[] { $"{{\"{token}\": []}}", "{\"hunter2\": []}" })
        {
            var (m, root) = WorkTree(json);
            using var _ = m;
            using var seams = new RulesSeams(RulesSeams.Fake(new FakeRulesFileSystem()));
            var (exit, stdout, stderr) = ExtractTestText.Run(m, "extract", "rule", "list");
            Assert.Contains($"{DetectionRulesFile.RepositoryPath(root)}: 'property 1' isn't allowed here;", stdout);
            Assert.DoesNotContain(token, stdout + stderr);
            Assert.DoesNotContain("hunter2", stdout + stderr);
            Assert.Equal(0, exit);
            var error = Assert.Throws<TswapCore.TswapException>(() => DetectionRulesFile.LoadRepository(root, _ => { }));
            Assert.DoesNotContain("hunter2", error.Message);
            Assert.DoesNotContain(token, error.Message);
        }
        var (rules, _) = Load(new FakeRulesFileSystem().WithFile("{\"hunter2\": []}"));
        Assert.Equal($"{P}: 'property 1' isn't one of key_words, value_prefixes, exclude_keys, exclude_paths, attach_settings, attach_ptrace_check, attach_allow_terminals, attach_terminal_variables, attach_terminal_programs.", rules.Invalid);
    }

    // ---------------------------------------------------------------- brief B3d (#171), D1: the attach policy

    private static RulesContent Load(string json, List<string>? warnings = null)
    {
        var (content, error) = DetectionRulesFile.Validate(Encoding.UTF8.GetBytes(json), P, true, (warnings ?? []).Add);
        Assert.True(error is null, "the file didn't load");
        return content!;
    }

    [Fact]
    public void Policy_Parsed()
    {
        var policy = Load("""
            {"attach_ptrace_check": "refuse", "attach_allow_terminals": ["kitty", "tmux"],
             "attach_terminal_variables": ["ALACRITTY_SOCKET", "\u0046OO", "TERM_PROGRAM=WarpTerminal"],
             "attach_terminal_programs": ["foot", "tmux: s"]}
            """).Terminals;
        Assert.Equal(PtraceCheck.Refuse, policy.Ptrace);
        Assert.True(policy.PtraceSet, "PtraceSet");
        Assert.Equal(["kitty", "tmux"], policy.AllowedTerminals);
        Assert.Equal(["ALACRITTY_SOCKET", "FOO", "TERM_PROGRAM=WarpTerminal"], policy.Variables);
        Assert.Equal(["foot", "tmux: s"], policy.Programs);
        foreach (var (word, check) in new[] { ("off", PtraceCheck.Off), ("warn", PtraceCheck.Warn) })
            Assert.Equal(check, Load($"{{\"attach_ptrace_check\": \"{word}\"}}").Terminals.Ptrace);
    }

    [Fact]
    public void Policy_Absent()
    {
        foreach (var json in new[] { "{}", "{\"key_words\": [\"zz\"], \"attach_settings\": []}" })
        {
            var policy = Load(json).Terminals;
            Assert.Equal(PtraceCheck.Warn, policy.Ptrace);
            Assert.False(policy.PtraceSet, "PtraceSet");
            Assert.True(policy.AllowedTerminals.Count == 0 && policy.Variables.Count == 0 && policy.Programs.Count == 0, "a list isn't empty");
        }
        Assert.Equal(PtraceCheck.Warn, TerminalPolicy.Default.Ptrace);
        Assert.Equal(PtraceCheck.Warn, RulesContent.Empty.Terminals.Ptrace);
    }

    [Fact]
    public void Policy_Warnings()
    {
        var warnings = new List<string>();
        var policy = Load("""
            {"attach_allow_terminals": ["kitty", "kitty"],
             "attach_terminal_variables": ["TMUX", "TERM_PROGRAM=VSCode", "W=Ab", "W=aB", "V", "V=x"],
             "attach_terminal_programs": ["Tmux", "foot", "FOOT"]}
            """, warnings).Terminals;
        Assert.Equal([
            $"Warning: {P}: 'attach_allow_terminals'[1] repeats 'attach_allow_terminals'[0]; it counts once.",
            $"Warning: {P}: 'attach_terminal_variables'[0] is built in already.",
            $"Warning: {P}: 'attach_terminal_variables'[1] is built in already.",
            $"Warning: {P}: 'attach_terminal_variables'[3] repeats 'attach_terminal_variables'[2]; it counts once.",
            $"Warning: {P}: 'attach_terminal_programs'[0] is built in already.",
            $"Warning: {P}: 'attach_terminal_programs'[2] repeats 'attach_terminal_programs'[1]; it counts once.",
        ], warnings);
        Assert.Equal(["kitty"], policy.AllowedTerminals);
        Assert.Equal(["TMUX", "TERM_PROGRAM=VSCode", "W=Ab", "V", "V=x"], policy.Variables);
        Assert.Equal(["Tmux", "foot"], policy.Programs);
    }

    [Fact]
    public void Policy_GoodBoundaries()
    {
        string[] variables =
        [
            new string('A', 128), "_", "a", "TERM_PROGRAM=WarpTerminal", "X=a=b", "A=~", "B=" + new string('b', 128),
        ];
        string[] programs = [new string('f', 15), "tmux: s", "a.b+c-d:e"];
        foreach (var v in variables)
            Assert.True(DetectionRulesFile.EntryRule(DetectionRulesFile.AttachTerminalVariablesList, v) is null, $"variable of {v.Length}");
        foreach (var p in programs)
            Assert.True(DetectionRulesFile.EntryRule(DetectionRulesFile.AttachTerminalProgramsList, p) is null, $"program of {p.Length}");
        var json = System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, string[]>
        {
            ["attach_terminal_variables"] = variables, ["attach_terminal_programs"] = programs,
        });
        var policy = Load(json).Terminals;
        Assert.Equal(variables, policy.Variables);
        Assert.Equal(programs, policy.Programs);
    }

    /// <summary>D3: B3c's markers as merged (AttachRuleChecks.cs MarkerNames, MarkerValues, MarkerComms), written out.</summary>
    [Fact]
    public void Markers_EqualB3c()
    {
        string[] names =
        [
            "TMUX", "STY", "ZELLIJ", "ZELLIJ_SESSION_NAME", "ZELLIJ_SESSION_ID", "ZELLIJ_SOCKET_DIR", "ABDUCO_SESSION", "ABDUCO_SOCKET",
            "KITTY_WINDOW_ID", "KITTY_PID", "KITTY_LISTEN_ON", "KITTY_PUBLIC_KEY", "WEZTERM_PANE", "WEZTERM_UNIX_SOCKET",
            "KONSOLE_DBUS_SERVICE", "KONSOLE_DBUS_SESSION", "KONSOLE_DBUS_WINDOW", "KONSOLE_VERSION", "NVIM", "NVIM_LISTEN_ADDRESS",
            "VIM_TERMINAL", "INSIDE_EMACS",
        ];
        string[] values = ["TERM_PROGRAM=vscode", "TERMINAL_EMULATOR=JetBrains-JediTerm"];
        string[] comms = ["tmux", "screen", "zellij", "dtach", "abduco", "kitty", "konsole", "wezterm", "nvim", "vim", "gvim", "emacs"];
        var b3c = names.Select(n => "name " + n).Concat(values.Select(v => "value " + v)).Concat(comms.Select(c => "comm " + c)).ToList();
        var grouped = TerminalMarkers.Groups.SelectMany(g => g.Variables.Select(n => "name " + n)
            .Concat(g.Values.Select(v => $"value {v.Name}={v.Value}")).Concat(g.Programs.Select(c => "comm " + c))).ToList();
        Assert.Equal(b3c.Order(StringComparer.Ordinal), grouped.Order(StringComparer.Ordinal)); // a partition: each exactly once
        Assert.Equal(["tmux", "screen", "zellij", "dtach", "abduco", "vscode", "jetbrains", "kitty", "wezterm", "konsole", "neovim", "vim", "emacs"],
            TerminalMarkers.Names);
    }
}

/// <summary>Brief B3d (#171), D1: a rules file holding all four policy keys, and the check that a write kept them.</summary>
internal static class PolicyFile
{
    /// <summary>The five lists (<paramref name="attach"/> as <c>attach_settings</c>), then the four keys in D1's order.</summary>
    public static string Json(string attach = "[]") =>
        "{\"key_words\": [], \"value_prefixes\": [], \"exclude_keys\": [], \"exclude_paths\": [], \"attach_settings\": " + attach + ",\n" +
        " \"attach_ptrace_check\": \"off\", \"attach_allow_terminals\": [\"kitty\", \"tmux\"],\n" +
        " \"attach_terminal_variables\": [\"ALACRITTY_SOCKET\", \"TERM_PROGRAM=WarpTerminal\"], \"attach_terminal_programs\": [\"foot\"]}";

    /// <summary>The written file holds the four keys with <see cref="Json"/>'s values, in D1's order after attach_settings.</summary>
    public static void Kept(byte[] written, string row)
    {
        using var doc = System.Text.Json.JsonDocument.Parse(written);
        var names = doc.RootElement.EnumerateObject().Select(p => p.Name).ToList();
        Assert.True(names.SequenceEqual([.. DetectionRulesFile.Lists, .. DetectionRulesFile.PolicyKeys]), $"{row}: the keys or their order");
        string[] List(string key) => [.. doc.RootElement.GetProperty(key).EnumerateArray().Select(e => e.GetString()!)];
        Assert.True(doc.RootElement.GetProperty("attach_ptrace_check").GetString() == "off", $"{row}: attach_ptrace_check");
        Assert.True(List("attach_allow_terminals").SequenceEqual(["kitty", "tmux"]), $"{row}: attach_allow_terminals");
        Assert.True(List("attach_terminal_variables").SequenceEqual(["ALACRITTY_SOCKET", "TERM_PROGRAM=WarpTerminal"]),
            $"{row}: attach_terminal_variables");
        Assert.True(List("attach_terminal_programs").SequenceEqual(["foot"]), $"{row}: attach_terminal_programs");
    }
}

/// <summary>
/// PR #521 review (MiMo r1 F1, rejected with evidence): the open flags differ per Linux architecture. Linux v6.17's
/// arch/arm64/include/uapi/asm/fcntl.h defines O_DIRECTORY 040000, O_NOFOLLOW 0100000 (0x8000), O_DIRECT 0200000 and
/// O_LARGEFILE 0400000; x86-64 takes include/uapi/asm-generic/fcntl.h, where O_NOFOLLOW is 00400000 (0x20000). These
/// facts pin the constants, so a later "fix" that unifies them fails here.
/// </summary>
public class RulesOpenFlagsTests
{
    [Fact]
    public void NoFollow_IsPerArchitecture()
    {
        Assert.Equal(0x20000, RealRulesFileSystem.LinuxX64NoFollow);
        Assert.Equal(0x8000, RealRulesFileSystem.LinuxArm64NoFollow);
        Assert.Equal(0x8000, RealRulesFileSystem.LinuxArmNoFollow); // arch/arm/include/uapi/asm/fcntl.h, v6.17
        Assert.Equal(0x800, RealRulesFileSystem.LinuxNonBlock);
        Assert.Equal(0x100, RealRulesFileSystem.LinuxNoCtty);
        Assert.Equal(0x80000, RealRulesFileSystem.LinuxCloexec);
        Assert.Equal(0x20000 | 0x800 | 0x100 | 0x80000, RealRulesFileSystem.LinuxOpenFlags(System.Runtime.InteropServices.Architecture.X64));
        Assert.Equal(0x8000 | 0x800 | 0x100 | 0x80000, RealRulesFileSystem.LinuxOpenFlags(System.Runtime.InteropServices.Architecture.Arm64));
        Assert.Equal(0x8000 | 0x800 | 0x100 | 0x80000, RealRulesFileSystem.LinuxOpenFlags(System.Runtime.InteropServices.Architecture.Arm));
        Assert.Equal(0x8000 | 0x800 | 0x100 | 0x80000, RealRulesFileSystem.LinuxOpenFlags(System.Runtime.InteropServices.Architecture.Armv6));
    }

    [Fact]
    public void AnUncheckedArchitecture_IsRefused()
    {
        // PR #521 review r2 (MiMo Important 2, GLM M-1): fail closed rather than guess another header's values.
        foreach (var architecture in new[] { System.Runtime.InteropServices.Architecture.X86, System.Runtime.InteropServices.Architecture.RiscV64,
                     System.Runtime.InteropServices.Architecture.Ppc64le, System.Runtime.InteropServices.Architecture.S390x,
            System.Runtime.InteropServices.Architecture.LoongArch64 })
            Assert.Null(RealRulesFileSystem.LinuxOpenFlags(architecture));
    }

    [Fact]
    public void TheFlags_PerOs_UnknownOsIsRefused()
    {
        // GLM r3 M-2: only Linux and macOS have flags; any other OS is refused, never treated as Linux.
        Assert.Equal(RealRulesFileSystem.MacOpenFlags, RealRulesFileSystem.OpenFlagsFor(isLinux: false, isMacOs: true, System.Runtime.InteropServices.Architecture.Arm64));
        Assert.Equal(RealRulesFileSystem.LinuxOpenFlags(System.Runtime.InteropServices.Architecture.X64),
            RealRulesFileSystem.OpenFlagsFor(isLinux: true, isMacOs: false, System.Runtime.InteropServices.Architecture.X64));
        Assert.Null(RealRulesFileSystem.OpenFlagsFor(isLinux: false, isMacOs: false, System.Runtime.InteropServices.Architecture.X64));
    }

    [UnixFact]
    public void UnknownFlags_TheReadSaysSo()
    {
        // GLM r3 M-2: the real file system with no known flags (the seam) says why, not "can't be opened".
        var root = TswapCli.ExtractFileFacts.Instance.RealPath(Directory.CreateTempSubdirectory("tswap-flags-").FullName)!;
        var flags = RealRulesFileSystem.FlagsForTests;
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "etc", "tswap"));
            var path = Path.Combine(root, "etc", "tswap", "detection-rules.json");
            File.WriteAllText(path, "{}");
            File.SetUnixFileMode(path, (UnixFileMode)0x1A4);
            RealRulesFileSystem.FlagsForTests = () => null;
            using var _ = new RulesSeams(new RulesLocation(path, DetectionRulesFile.Default().FileSystem, ProcessHardening.Platform.Linux,
                new HashSet<uint> { 0, new TswapCore.UnixOwnership().EffectiveUid }, root));
            var rules = DetectionRulesFile.LoadOperator(_ => { });
            Assert.Equal(OperatorRulesStatus.Ignored, rules.Status);
            Assert.Equal($"{path} {DetectionRulesFile.UnknownFlagsPhrase}", rules.Reason);
        }
        finally
        {
            RealRulesFileSystem.FlagsForTests = flags;
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void MacOs_FromXnusFcntlH()
    {
        // xnu bsd/sys/fcntl.h: O_NOFOLLOW 0x00000100, O_NONBLOCK 0x00000004, O_NOCTTY 0x00020000, O_CLOEXEC 0x01000000.
        Assert.Equal((0x100, 0x4, 0x20000, 0x1000000),
            (RealRulesFileSystem.MacNoFollow, RealRulesFileSystem.MacNonBlock, RealRulesFileSystem.MacNoCtty, RealRulesFileSystem.MacCloexec));
        Assert.Equal(0x100 | 0x4 | 0x20000 | 0x1000000, RealRulesFileSystem.MacOpenFlags);
    }
}

/// <summary>
/// Brief T72b (#171), Task 5: the operator file's trust checks over the real file system (<see cref="RealRulesFileSystem"/>),
/// with the test's own uid trusted and the walk stopping at its temp folder.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class OperatorRulesRealFolderTests : IDisposable
{
    private readonly string _root;
    private readonly string _path;

    public OperatorRulesRealFolderTests()
    {
        _root = TswapCli.ExtractFileFacts.Instance.RealPath(Directory.CreateTempSubdirectory("tswap-rules-").FullName)!;
        Directory.CreateDirectory(Path.Combine(_root, "etc", "tswap"));
        _path = Path.Combine(_root, "etc", "tswap", "detection-rules.json");
    }

    public void Dispose() => Directory.Delete(_root, true);

    private RulesLocation Location() =>
        new(_path, DetectionRulesFile.Default().FileSystem, ProcessHardening.Platform.Linux,
            new HashSet<uint> { 0, new TswapCore.UnixOwnership().EffectiveUid }, _root);

    private OperatorRules Load()
    {
        using var _ = new RulesSeams(Location());
        return DetectionRulesFile.LoadOperator(_ => { });
    }

    private void Write(string text, UnixFileMode mode = (UnixFileMode)0x1A4)
    {
        File.WriteAllText(_path, text);
        File.SetUnixFileMode(_path, mode);
    }

    [UnixFact]
    public void AValid0644File_Applies()
    {
        Write("{\"key_words\": [\"zz\"]}");
        var rules = Load();
        Assert.Equal(OperatorRulesStatus.Applied, rules.Status);
        Assert.Equal(["zz"], rules.Content.KeyWords);
    }

    [UnixFact]
    public void ASecondHardLink_ChangesNothing()
    {
        Write("{}");
        File.CreateHardLink(Path.Combine(_root, "etc", "other"), _path);
        Assert.Equal(OperatorRulesStatus.Applied, Load().Status);
    }

    [UnixFact]
    public void ASymlinkAtTheFinalComponent_IsNotARegularFile()
    {
        var target = Path.Combine(_root, "etc", "tswap", "target.json");
        File.WriteAllText(target, "{}");
        File.SetUnixFileMode(target, (UnixFileMode)0x1A4);
        File.CreateSymbolicLink(_path, target);
        var rules = Load();
        Assert.Equal(OperatorRulesStatus.Ignored, rules.Status);
        Assert.Equal($"{target} isn't a regular file", rules.Reason);
    }

    [UnixFact]
    public void AFifo_IsNotARegularFile_WithoutAHang()
    {
        Assert.Equal(0, mkfifo(_path, 0x1A4));
        var rules = Load();
        Assert.Equal($"{_path} isn't a regular file", rules.Reason);
    }

    [UnixFact]
    public void A64KiBPlusOneFile_IsTooLarge()
    {
        Write("{\"key_words\": [\"" + new string('a', 65_537 - 19) + "\"]}");
        Assert.Equal(65_537, new FileInfo(_path).Length);
        Assert.Equal($"{_path}: larger than 64 KiB.", Load().Invalid);
    }

    [UnixFact]
    public void AMode000File_CantBeOpened()
    {
        if (Environment.IsPrivilegedProcess)
            return;
        Write("{}", UnixFileMode.None);
        Assert.Equal($"{_path} can't be opened", Load().Reason);
    }

    [UnixFact]
    public void A0664File_IsGroupWritable()
    {
        Write("{}", (UnixFileMode)0x1B4);
        Assert.Equal($"{_path} is writable by its group or others", Load().Reason);
    }

    [System.Runtime.InteropServices.DllImport("libc", SetLastError = true)]
    private static extern int mkfifo(string path, uint mode);
}
