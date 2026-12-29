using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using RedactingPty;
using TswapCli;
using TswapCore;
using TswapCore.Agent;
using TswapCore.Broker;
using TswapCore.Vault;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests;

/// <summary>
/// Issue #251, task 1: <c>run</c> learns the <c>{{@path}}</c> file token. tswap fills the file's
/// <c># tswap:</c> markers into a private, user-only folder, hands the child that copy's path and
/// redacts every form of every value it wrote from the child's output. In-process: the PTY runner is
/// faked through <see cref="CommandContext.PtyRunner"/> (it streams the "child's" output through the
/// real <see cref="StreamRedactor"/>, as every RedactingPty runner does), and the private folder's
/// seams (names, stat, euid, signals, cleanup steps) through <see cref="FilledFilesEnvironment"/>.
/// </summary>
public sealed partial class RunFileTokenTests : IDisposable
{
    private readonly ITestOutputHelper _output;
    private readonly string _tempDir;
    private readonly string _configDir;
    private readonly string _work;
    private readonly string _xdg;
    private readonly string _tmpRoot;
    private readonly byte[] _testKey =
        Convert.FromHexString("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF");
    private readonly FakePty _pty = new();
    private readonly List<CleanupStep> _cleanup = [];
    private readonly Dictionary<string, byte[]> _onDiskAtZeroing = [];
    private readonly List<int> _forwarded = [];
    private readonly ManualResetEventSlim _forwardedEvent = new();
    private Action<int>? _signalHandler;
    private FilledFilesEnvironment _env;

    private const string Value = "s3cr3t-db-value-123";

    public RunFileTokenTests(ITestOutputHelper output)
    {
        _output = output;
        _tempDir = Path.Combine(Path.GetTempPath(), "tswap-runfile-test-" + Guid.NewGuid().ToString("N")[..8]);
        _configDir = Path.Combine(_tempDir, "config");
        _work = Path.Combine(_tempDir, "work");
        _xdg = Path.Combine(_tempDir, "xdg");
        _tmpRoot = Path.Combine(_tempDir, "tmp");
        foreach (var dir in new[] { _configDir, _work, _xdg, _tmpRoot })
            Directory.CreateDirectory(dir);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(_xdg, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        _env = FilledFilesEnvironment.FromSystem() with
        {
            XdgRuntimeDir = _xdg,
            TempRoot = _tmpRoot,
            CurrentDirectory = _work,
            RegisterSignals = handler =>
            {
                _signalHandler = handler;
                return new Unregister(() => _signalHandler = null);
            },
            SignalChildren = signal =>
            {
                lock (_forwarded)
                    _forwarded.Add(signal);
                _forwardedEvent.Set();
                return 1;
            },
            Recorder = step =>
            {
                if (step.Kind == CleanupKind.Zeroed)
                    _onDiskAtZeroing[step.Path] = File.ReadAllBytes(step.Path);
                _cleanup.Add(step);
            },
        };

        Assert.Equal(0, Run("init", "--yubikey").Exit);
        Ingest("db-pw", Value);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, true);
    }

    private sealed class Unregister(Action action) : IDisposable
    {
        public void Dispose() => action();
    }

    /// <summary>
    /// A stand-in for RedactingPty's runners: records argv, runs <see cref="During"/> while "the child
    /// runs", and streams the child's output (<see cref="Child"/>) through <see cref="StreamRedactor"/>
    /// in chunks of <see cref="ChunkSize"/> characters, with <c>\n</c> turned into <c>\r\n</c> first
    /// when <see cref="CrLf"/> is set (a PTY's output translation), or with every <c>\n</c> turned into
    /// <c>\r\n</c> and any <c>\r</c> left alone when <see cref="Onlcr"/> is set (what a real PTY's ONLCR
    /// does to a value that already holds <c>\r\n</c>: <c>\r\r\n</c>).
    /// </summary>
    private sealed class FakePty : IPtyRunner
    {
        public Func<string[], string> Child { get; set; } = _ => "";
        public Action<string[]>? During { get; set; }
        public int ExitCode { get; set; }
        public int ChunkSize { get; set; } = 4096;
        public bool CrLf { get; set; }
        public bool Onlcr { get; set; }
        public string[]? Argv { get; private set; }
        public int Starts { get; private set; }
        public StringBuilder Output { get; } = new();

        public int Run(string[] argv, IReadOnlyList<StreamReplacement> replacements) =>
            Run(argv, replacements, new RedactionOptions());

        // Brief T16-S3: run passes its fingerprint matcher; the redactor applies it with the plaintext.
        public int Run(string[] argv, IReadOnlyList<StreamReplacement> replacements, RedactionOptions options)
        {
            Starts++;
            Argv = argv;
            During?.Invoke(argv);
            var raw = Child(argv);
            if (CrLf)
                raw = raw.Replace("\r\n", "\n").Replace("\n", "\r\n");
            if (Onlcr)
                raw = raw.Replace("\n", "\r\n");
            var redactor = new StreamRedactor(replacements, options.Matchers);
            for (var i = 0; i < raw.Length; i += ChunkSize)
                Output.Append(redactor.ProcessChunk(raw.Substring(i, Math.Min(ChunkSize, raw.Length - i))));
            Output.Append(redactor.Flush());
            return ExitCode;
        }
    }

    private (int Exit, string Out, string Err) Run(params string[] args)
    {
        var console = new FakeConsole();
        var (verbose, commandArgs) = CliEnvironment.SplitGlobalFlags(args);
        var env = new CliEnvironment { Prefix = "tswap", ConfigDir = _configDir, Verbose = verbose, CommandArgs = commandArgs };
        var storage = VaultStores.Open(_configDir, warnings: console.Error);
        var yubiKeys = new TestKeyYubiKeyService(_testKey);
        var unlocker = new VaultUnlocker(yubiKeys, overrideKey: _testKey);
        var ctx = new CommandContext(console, env, storage, yubiKeys, unlocker, _testKey, SudoBypass: true)
        {
            PtyRunner = () => _pty,
            FilledFilesEnvironment = _env,
        };
        var exit = CliRunner.Run(ctx, env.CommandArgs);
        return (exit, console.OutText, console.ErrorText);
    }

    private void Ingest(string name, string value)
    {
        var console = new FakeConsole(value);
        var env = new CliEnvironment { Prefix = "tswap", ConfigDir = _configDir, Verbose = false, CommandArgs = ["ingest", name] };
        var storage = VaultStores.Open(_configDir, warnings: console.Error);
        var yubiKeys = new TestKeyYubiKeyService(_testKey);
        var ctx = new CommandContext(console, env, storage, yubiKeys, new VaultUnlocker(yubiKeys, overrideKey: _testKey), _testKey, SudoBypass: true);
        Assert.True(CliRunner.Run(ctx, env.CommandArgs) == 0, console.ErrorText);
    }

    // The vault as a command sees it (the same unlock as Run's context).
    private SecretsDb Db()
    {
        var console = new FakeConsole();
        var env = new CliEnvironment { Prefix = "tswap", ConfigDir = _configDir, Verbose = false, CommandArgs = [] };
        var yubiKeys = new TestKeyYubiKeyService(_testKey);
        var ctx = new CommandContext(console, env, VaultStores.Open(_configDir), yubiKeys,
            new VaultUnlocker(yubiKeys, overrideKey: _testKey), _testKey, SudoBypass: true);
        return ctx.LoadSecrets(ctx.Unlock(ctx.Storage.LoadConfig()));
    }

    private string WriteFile(string relative, string content)
    {
        var path = Path.Combine(_work, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
        return path;
    }

    private const string ValuesYaml = "db:\n  password: \"\"  # tswap: db-pw\n  user: app\n";

    private IEnumerable<string> RunFolders() =>
        new[] { _xdg, _tmpRoot }.SelectMany(root => Directory.EnumerateDirectories(root, "tswap-run-*"));

    private IEnumerable<string> CopyPaths(string[] argv) =>
        argv.Where(a => a.StartsWith(_xdg, StringComparison.Ordinal) || a.StartsWith(_tmpRoot, StringComparison.Ordinal));

    private string CopyPath(string[] argv) => CopyPaths(argv).Single();

    /// <summary>The copy's run folder: <c>&lt;root&gt;/tswap-run-…/&lt;n&gt;/&lt;file&gt;</c>.</summary>
    private static string RunFolderOf(string copy) => Path.GetDirectoryName(Path.GetDirectoryName(copy)!)!;

    private static string Base64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s));
    private static string Base64Url(string s) => Base64(s).Replace('+', '-').Replace('/', '_');

    // ------------------------------------------------------------------ the filled copy

    [Fact]
    public void RunFileToken_ChildGetsTheFilledFile()
    {
        WriteFile("values.yaml", ValuesYaml);
        string? seen = null;
        _pty.During = argv => seen = File.ReadAllText(CopyPath(argv));

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Equal(["helm", "template", "-f"], _pty.Argv![..3]);
        Assert.True(Path.IsPathRooted(_pty.Argv[3]), _pty.Argv[3]);
        Assert.Equal("values.yaml", Path.GetFileName(_pty.Argv[3]));
        Assert.Equal(Apply.ApplySecrets(ValuesYaml, Db()), seen);
        Assert.Contains(Value, seen);
    }

    /// <summary>#527: the copy starts with the file's UTF-8 byte order mark, and only when the file has one.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RunFileToken_KeepsTheFilesBom(bool bom)
    {
        File.WriteAllText(Path.Combine(_work, "values.yaml"), ValuesYaml, new UTF8Encoding(bom));
        byte[] seen = [];
        _pty.During = argv => seen = File.ReadAllBytes(CopyPath(argv));

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Equal([.. bom ? Encoding.UTF8.GetPreamble() : [], .. Encoding.UTF8.GetBytes(Apply.ApplySecrets(ValuesYaml, Db()))], seen);
    }

    [Fact]
    public void RunFileToken_ChildOutputIsRedacted()
    {
        WriteFile("values.yaml", ValuesYaml);
        _pty.Child = argv => File.ReadAllText(CopyPath(argv));

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        var output = _pty.Output.ToString();
        Assert.Contains("password: \"[REDACTED: db-pw]\"", output);
        Assert.DoesNotContain(Value, output);
    }

    [Fact]
    public void RunFileToken_EscapedValueIsRedacted()
    {
        const string value = "pa\"ss\\word-xyz";
        const string escaped = "pa\\\"ss\\\\word-xyz";
        Ingest("esc", value);
        WriteFile("values.yaml", "password: \"\"  # tswap: esc\n");
        string? copy = null;
        _pty.Child = argv => (copy = File.ReadAllText(CopyPath(argv))) + "\nraw: " + value + "\n";

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Contains(escaped, copy); // the file really holds the escaped form
        var output = _pty.Output.ToString();
        Assert.DoesNotContain(escaped, output);
        Assert.DoesNotContain(value, output);
        Assert.Contains("[REDACTED: esc]", output);
    }

    [Fact]
    public void RunFileToken_SingleQuotedAndDoubleQuotedFormsRedacted()
    {
        const string value = "a\"b'c\\d-secret";
        const string doubleQuoted = "a\\\"b'c\\\\d-secret";
        const string singleQuoted = "a\"b''c\\d-secret";
        Ingest("quoted", value);
        WriteFile("values.yaml", "p1: \"\"  # tswap: quoted\np2: ''  # tswap: quoted\n");
        string? copy = null;
        _pty.Child = argv => (copy = File.ReadAllText(CopyPath(argv))) + "\nraw: " + value + "\n";

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Contains(doubleQuoted, copy);
        Assert.Contains(singleQuoted, copy);
        var output = _pty.Output.ToString();
        Assert.DoesNotContain(value, output);
        Assert.DoesNotContain(doubleQuoted, output);
        Assert.DoesNotContain(singleQuoted, output);
        Assert.Contains("p1: \"[REDACTED: quoted]\"", output);
        Assert.Contains("p2: '[REDACTED: quoted]'", output);
    }

    [Fact]
    public void RunFileToken_Base64OfValueRedacted()
    {
        // '>' and '?' give '+' and '/' in base64, and the length gives padding, so all four forms differ.
        const string value = "db>>pass??word~~1";
        Ingest("b64", value);
        Assert.Contains("=", Base64(value));
        Assert.NotEqual(Base64(value), Base64Url(value));
        WriteFile("values.yaml", "password: \"\"  # tswap: b64\n");
        _pty.Child = _ => $"data:\n  a: {Base64(value)}\n  b: {Base64(value).TrimEnd('=')}\n  c: {Base64Url(value)}\n  d: {Base64Url(value).TrimEnd('=')}\n";

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        var output = _pty.Output.ToString();
        foreach (var form in new[] { Base64(value), Base64(value).TrimEnd('='), Base64Url(value), Base64Url(value).TrimEnd('=') })
            Assert.DoesNotContain(form, output);
        foreach (var key in new[] { "a", "b", "c", "d" })
            Assert.Contains($"  {key}: [REDACTED: b64]", output);
    }

    [Fact]
    public void Run_NameToken_Base64Redacted()
    {
        const string value = "db>>pass??word~~1";
        Ingest("b64", value);
        _pty.Child = _ => $"a: {Base64(value)}\nb: {Base64(value).TrimEnd('=')}\nc: {Base64Url(value)}\nd: {Base64Url(value).TrimEnd('=')}\n";

        var (exit, _, err) = Run("run", "mytool", "--password={{b64}}");

        Assert.True(exit == 0, err);
        var output = _pty.Output.ToString();
        foreach (var form in new[] { Base64(value), Base64(value).TrimEnd('='), Base64Url(value), Base64Url(value).TrimEnd('=') })
            Assert.DoesNotContain(form, output);
        foreach (var key in new[] { "a", "b", "c", "d" })
            Assert.Contains($"{key}: [REDACTED: b64]", output);
    }

    [Fact]
    public void RunFileToken_MultiLineValueRedacted()
    {
        const string body1 = "MIIBVwIBADANBgkqhkiG9w0BAQEFAASCAUEwggE9AgEAAkEAq7BFUpkGp3";
        const string body2 = "+Gz8XxKE0VYg9NdOzSgEsdrVbOdCD1wb1Z3Q3aDdYXr8Zg3vIfLQ==";
        const string value = "-----BEGIN PRIVATE KEY-----\n" + body1 + "\n" + body2 + "\n-----END PRIVATE KEY-----";
        Ingest("pem", value);
        WriteFile("values.yaml", "key: \"\"  # tswap: pem\n");
        var crlfValue = value.Replace("\n", "\r\n");
        _pty.CrLf = true;
        _pty.ChunkSize = 7; // every form straddles several relay chunks
        _pty.Child = argv => File.ReadAllText(CopyPath(argv)) + "\nb64: " + Base64(crlfValue) + "\nraw: " + value + "\n";

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        var output = _pty.Output.ToString();
        Assert.DoesNotContain(body1, output);
        Assert.DoesNotContain(body2, output);
        Assert.DoesNotContain(Base64(crlfValue)[..40], output);
        Assert.DoesNotContain(Base64(crlfValue)[^40..], output);
        Assert.DoesNotContain("-----END PRIVATE KEY-----", output);
        Assert.Contains("key: \"[REDACTED: pem]\"", output);
        Assert.Contains("b64: [REDACTED: pem]", output);
        Assert.Contains("raw: [REDACTED: pem]", output);
    }

    // A value with Windows line endings (a PEM pasted from Windows): the PTY turns its \n into \r\n and
    // leaves its \r, so a tool printing it verbatim shows \r\r\n line breaks.
    [Fact]
    public void RunFileToken_CrLfValueRedacted_AfterPtyTranslation()
    {
        const string value = "-----BEGIN PRIVATE KEY-----\r\nMIIBVwIBADANBgkqhkiG9w0BAQEFAASCAUEw\r\n-----END PRIVATE KEY-----";
        Ingest("pem", value);
        WriteFile("values.yaml", "key: \"\"  # tswap: pem\n");
        _pty.Onlcr = true;
        _pty.Child = _ => "raw: " + value + "\n";

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        var output = _pty.Output.ToString();
        Assert.DoesNotContain("MIIBVwIBADANBgkqhkiG9w0BAQEFAASCAUEw", output);
        Assert.Equal("raw: [REDACTED: pem]\r\n", output);
    }

    // The same value printed by a tool that normalises line endings to \n (no PTY translation here).
    [Fact]
    public void RunFileToken_CrLfValueRedacted_InItsLfForm()
    {
        const string value = "-----BEGIN PRIVATE KEY-----\r\nMIIBVwIBADANBgkqhkiG9w0BAQEFAASCAUEw\r\n-----END PRIVATE KEY-----";
        Ingest("pem", value);
        WriteFile("values.yaml", "key: \"\"  # tswap: pem\n");
        _pty.Child = _ => "raw: " + value.Replace("\r\n", "\n") + "\nb64: " + Base64(value.Replace("\r\n", "\n")) + "\n";

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Equal("raw: [REDACTED: pem]\nb64: [REDACTED: pem]\n", _pty.Output.ToString());
    }

    [Fact]
    public void RunFileToken_BurnedValueWarns()
    {
        WriteFile("values.yaml", ValuesYaml);
        Assert.Equal(0, Run("burn", "db-pw", "seen in a log").Exit);

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.Equal(0, exit);
        Assert.Contains("Warning: Secret 'db-pw' is burned (line 2)", err);
    }

    [Fact]
    public void RunFileToken_VerboseLineMasksFileTokens()
    {
        WriteFile("values.yaml", ValuesYaml);

        var (exit, stdout, err) = Run("-v", "run", "helm", "template", "-f", "{{@values.yaml}}", "--set", "pw={{db-pw}}");

        Assert.True(exit == 0, err);
        Assert.Contains("Executing: helm template -f ******** --set pw=********", stdout);
        Assert.Contains("Found files: values.yaml", stdout);
        Assert.DoesNotContain("tswap-run-", stdout);
    }

    // ------------------------------------------------------------------ the private folder

    [UnixFact("Unix modes and owners; Windows has RunFileToken_WindowsFolderAclIsCurrentUserOnly")]
    public void RunFileToken_FolderIsPrivate()
    {
        WriteFile("values.yaml", ValuesYaml);
        var euid = new UnixOwnership().EffectiveUid;
        (BrokerNative.EntryType, UnixFileMode, uint)? folder = null, sub = null, file = null;
        string? copy = null;
        _pty.During = argv =>
        {
            copy = CopyPath(argv);
            folder = BrokerNative.LStat(RunFolderOf(copy));
            sub = BrokerNative.LStat(Path.GetDirectoryName(copy)!);
            file = BrokerNative.LStat(copy);
        };

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        const UnixFileMode rwx = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        Assert.Equal((BrokerNative.EntryType.Directory, rwx, euid), folder);
        Assert.Equal((BrokerNative.EntryType.Directory, rwx, euid), sub);
        Assert.Equal((BrokerNative.EntryType.Regular, UnixFileMode.UserRead | UnixFileMode.UserWrite, euid), file);
        Assert.StartsWith(Path.Combine(_xdg, "tswap-run-"), copy);
        Assert.Matches("^tswap-run-[0-9a-f]{16}$", Path.GetFileName(RunFolderOf(copy!)));
    }

    [WindowsFact("Windows ACLs; Unix has RunFileToken_FolderIsPrivate (it runs on CI's windows-latest leg)")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")] // the ACL calls; elsewhere it is skipped
    public void RunFileToken_WindowsFolderAclIsCurrentUserOnly()
    {
        WriteFile("values.yaml", ValuesYaml);
        bool? isProtected = null;
        List<(string Sid, AccessControlType Type)> rules = [];
        _pty.During = argv =>
        {
            var security = new DirectoryInfo(RunFolderOf(CopyPath(argv))).GetAccessControl();
            isProtected = security.AreAccessRulesProtected;
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                rules.Add((rule.IdentityReference.Value, rule.AccessControlType));
        };

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.True(isProtected, "inheritance from the parent must be removed");
        var me = WindowsIdentity.GetCurrent().User!.Value;
        Assert.NotEmpty(rules);
        Assert.All(rules, r => Assert.Equal((me, AccessControlType.Allow), r));
    }

    [Fact]
    public void RunFileToken_FolderRemovedAfterSuccess() => FolderRemovedAndZeroed(childExit: 0);

    [Fact]
    public void RunFileToken_ChildFails_FolderRemoved() => FolderRemovedAndZeroed(childExit: 3);

    private void FolderRemovedAndZeroed(int childExit)
    {
        WriteFile("values.yaml", ValuesYaml);
        WriteFile("other.yaml", "token: \"\"  # tswap: db-pw\n");
        List<(string Path, long Length)> copies = [];
        _pty.During = argv => copies.AddRange(CopyPaths(argv).Select(p => (p, new FileInfo(p).Length)));
        _pty.ExitCode = childExit;

        var (exit, _, _) = Run("run", "helm", "template", "-f", "{{@values.yaml}}", "-f", "{{@other.yaml}}");

        Assert.Equal(childExit, exit);
        Assert.Empty(RunFolders());
        Assert.Equal(2, copies.Count);
        foreach (var (path, length) in copies)
        {
            Assert.True(length > 0);
            var zeroed = _cleanup.FindIndex(s => s.Kind == CleanupKind.Zeroed && s.Path == path);
            var deleted = _cleanup.FindIndex(s => s.Kind == CleanupKind.Deleted && s.Path == path);
            Assert.True(zeroed >= 0 && deleted > zeroed, $"{path}: zeroed at {zeroed}, deleted at {deleted}");
            Assert.Equal(length, _cleanup[zeroed].Length);
            Assert.Equal(new byte[length], _onDiskAtZeroing[path]);
            Assert.False(File.Exists(path));
        }
    }

    [Fact]
    public void RunFileToken_StaleFolders_Swept()
    {
        var old = Path.Combine(_tmpRoot, "tswap-run-0123456789abcdef");
        var fresh = Path.Combine(_tmpRoot, "tswap-run-fedcba9876543210");
        foreach (var dir in new[] { old, fresh })
        {
            MakeRunFolder(dir);
            File.WriteAllText(Path.Combine(dir, "1", "values.yaml"), "left over");
        }
        Directory.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddHours(-2));
        Directory.SetLastWriteTimeUtc(fresh, DateTime.UtcNow.AddMinutes(-30));
        WriteFile("values.yaml", ValuesYaml);
        bool? oldGoneAtChildStart = null;
        _pty.During = _ => oldGoneAtChildStart = !Directory.Exists(old);

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.True(oldGoneAtChildStart, "the stale folder is swept when run starts");
        var staleCopy = Path.Combine(old, "1", "values.yaml");
        Assert.Contains(_cleanup, step => step.Kind == CleanupKind.Zeroed && step.Path == staleCopy);
        Assert.All(_onDiskAtZeroing[staleCopy], b => Assert.Equal(0, b));
        Assert.True(Directory.Exists(fresh), "a folder younger than an hour is kept");
        Assert.Equal("left over", File.ReadAllText(Path.Combine(fresh, "1", "values.yaml")));
    }

    [Fact]
    public void RunFileToken_SweepSkipsLiveFolder()
    {
        List<IDisposable> locks = [];
        try
        {
            foreach (var root in RunRoots())
            {
                foreach (var name in new[] { "tswap-run-1111111111111111", "tswap-run-2222222222222222" })
                {
                    var dir = Path.Combine(root, name);
                    MakeRunFolder(dir);
                    File.WriteAllText(Path.Combine(dir, "1", "values.yaml"), "left over");
                    File.WriteAllText(Path.Combine(dir, ".lock"), "");
                }
                locks.Add(HoldLock(Path.Combine(root, "tswap-run-1111111111111111", ".lock")));
                foreach (var name in new[] { "tswap-run-1111111111111111", "tswap-run-2222222222222222" })
                    Directory.SetLastWriteTimeUtc(Path.Combine(root, name), DateTime.UtcNow.AddHours(-2));
            }
            WriteFile("values.yaml", ValuesYaml);

            var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

            Assert.True(exit == 0, err);
            foreach (var root in RunRoots())
            {
                Assert.True(File.Exists(Path.Combine(root, "tswap-run-1111111111111111", "1", "values.yaml")), $"live folder in {root} kept");
                Assert.False(Directory.Exists(Path.Combine(root, "tswap-run-2222222222222222")), $"dead folder in {root} removed");
            }
        }
        finally
        {
            foreach (var l in locks)
                l.Dispose();
        }
    }

    // A run folder as tswap makes it (mode 0700 on Unix: the sweep touches no other), with subfolder 1.
    private static void MakeRunFolder(string dir)
    {
        if (OperatingSystem.IsWindows())
        {
            // As tswap makes it on Windows: a current-user-only access list (the sweep touches no other).
            Assert.True(WindowsPrivateFolder.TryCreate(dir), $"couldn't create {dir}");
            Assert.True(WindowsPrivateFolder.TryCreate(Path.Combine(dir, "1")), $"couldn't create {dir}\\1");
            return;
        }
        const UnixFileMode rwx = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        Directory.CreateDirectory(dir, rwx);
        Directory.CreateDirectory(Path.Combine(dir, "1"), rwx);
    }

    // The roots tswap uses and sweeps: Windows never uses $XDG_RUNTIME_DIR, only the temp folder.
    private string[] RunRoots() => OperatingSystem.IsWindows() ? [_tmpRoot] : [_xdg, _tmpRoot];

    // Where tswap makes its run folder: $XDG_RUNTIME_DIR when private (Unix), else the temp folder.
    private string OwnRoot() => OperatingSystem.IsWindows() ? _tmpRoot : _xdg;

    private static IDisposable HoldLock(string path)
    {
        if (OperatingSystem.IsWindows())
            return new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        var stream = UnixLockFile.TryTake(path, out var held);
        Assert.False(held);
        Assert.NotNull(stream);
        return stream;
    }

    [Fact]
    public void RunFileToken_PrecreatedFolderOrSymlinkNeverWrittenThrough()
    {
        WriteFile("values.yaml", ValuesYaml);
        var taken = Path.Combine(OwnRoot(), "tswap-run-aaaaaaaaaaaaaaaa");
        Directory.CreateDirectory(taken);
        Queue<string> names = new(["tswap-run-aaaaaaaaaaaaaaaa", "tswap-run-bbbbbbbbbbbbbbbb"]);
        _env = _env with { NewFolderName = () => names.Dequeue() };
        string? copy = null;
        _pty.During = argv => copy = CopyPath(argv);

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Equal(Path.Combine(OwnRoot(), "tswap-run-bbbbbbbbbbbbbbbb"), RunFolderOf(copy!));
        Assert.Empty(Directory.EnumerateFileSystemEntries(taken));

        if (OperatingSystem.IsWindows())
        {
            _output.WriteLine("SKIPPED (the rest): symlinks and the Unix stat seam.");
            return;
        }

        // A symlink at the first name is never written through.
        var target = Path.Combine(_tempDir, "target");
        Directory.CreateDirectory(target);
        Directory.CreateSymbolicLink(Path.Combine(_xdg, "tswap-run-cccccccccccccccc"), target);
        names = new(["tswap-run-cccccccccccccccc", "tswap-run-dddddddddddddddd"]);
        (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");
        Assert.True(exit == 0, err);
        Assert.Equal(Path.Combine(_xdg, "tswap-run-dddddddddddddddd"), RunFolderOf(copy!));
        Assert.Empty(Directory.EnumerateFileSystemEntries(target));

        // A group-writable or foreign-owned $XDG_RUNTIME_DIR falls back to the temp root.
        var euid = new UnixOwnership().EffectiveUid;
        foreach (var (mode, uid) in new[]
                 {
                     (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupWrite, euid),
                     (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, euid + 1),
                 })
        {
            _env = _env with
            {
                NewFolderName = FilledFilesEnvironment.FromSystem().NewFolderName,
                Stat = path => path == _xdg ? (BrokerNative.EntryType.Directory, mode, uid) : BrokerNative.LStat(path),
            };
            (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");
            Assert.True(exit == 0, err);
            Assert.Equal(_tmpRoot, Path.GetDirectoryName(RunFolderOf(copy!)));
        }
    }

    // ------------------------------------------------------------------ paths

    [Fact]
    public void RunFileToken_PathForms()
    {
        WriteFile("values.yaml", ValuesYaml);
        WriteFile("my values.yaml", "token: \"\"  # tswap: db-pw\n");
        Directory.CreateDirectory(Path.Combine(_work, "sub"));
        _env = _env with { CurrentDirectory = Path.Combine(_work, "sub") };
        Dictionary<string, string> contents = [];
        _pty.During = argv =>
        {
            foreach (var p in CopyPaths(argv))
                contents[p] = File.ReadAllText(p);
        };

        var (exit, _, err) = Run("run", "helm", "template",
            "-f", "{{@../values.yaml}}", "-f", "{{@../my values.yaml}}", "-f", "{{@../sub/../values.yaml}}", "--set", "pw={{db-pw}}");

        Assert.True(exit == 0, err);
        var argv = _pty.Argv!;
        Assert.Equal(argv[3], argv[7]); // the same file twice: one copy
        Assert.NotEqual(argv[3], argv[5]);
        Assert.Equal("my values.yaml", Path.GetFileName(argv[5]));
        Assert.Equal(2, contents.Count);
        Assert.Equal(Apply.ApplySecrets(ValuesYaml, Db()), contents[argv[3]]);
        Assert.Equal(Apply.ApplySecrets("token: \"\"  # tswap: db-pw\n", Db()), contents[argv[5]]);
        Assert.Equal($"pw={Value}", argv[9]);
        Assert.Equal(RunFolderOf(argv[3]), RunFolderOf(argv[5])); // one run folder, one subfolder per file
        Assert.NotEqual(Path.GetDirectoryName(argv[3]), Path.GetDirectoryName(argv[5]));
    }

    [Fact]
    public void RunFileToken_SameBaseNameTwoFiles()
    {
        WriteFile(Path.Combine("a", "values.yaml"), "a: \"\"  # tswap: db-pw\n");
        WriteFile(Path.Combine("b", "values.yaml"), "b: ''  # tswap: db-pw\n");
        Dictionary<string, string> contents = [];
        _pty.During = argv =>
        {
            foreach (var p in CopyPaths(argv))
                contents[p] = File.ReadAllText(p);
        };

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@a/values.yaml}}", "-f", "{{@b/values.yaml}}");

        Assert.True(exit == 0, err);
        var argv = _pty.Argv!;
        Assert.NotEqual(argv[3], argv[5]);
        Assert.Equal("values.yaml", Path.GetFileName(argv[3]));
        Assert.Equal("values.yaml", Path.GetFileName(argv[5]));
        Assert.Equal($"a: \"{Value}\"  # tswap: db-pw\n", contents[argv[3]]);
        Assert.Equal($"b: '{Value}'  # tswap: db-pw\n", contents[argv[5]]);
    }

    [Fact]
    public void RunFileToken_ValueContainingFileTokenIsText()
    {
        Ingest("looks-like-file", "{{@/etc/passwd}}");
        WriteFile("values.yaml", ValuesYaml);

        var (exit, _, err) = Run("run", "mytool", "--opt={{looks-like-file}}", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        var argv = _pty.Argv!;
        Assert.Equal("--opt={{@/etc/passwd}}", argv[1]);
        Assert.Single(CopyPaths(argv));
        Assert.Equal("values.yaml", Path.GetFileName(argv[3]));
    }

    // ------------------------------------------------------------------ refusals

    public static TheoryData<string, string, string> RefusalCases => new()
    {
        { "missing.yaml", "", "not found" },
        { "values.yaml", "plain: text\n", "no '# tswap:' markers" },
        { "values.yaml", "password: \"\"  # tswap: no-such-secret\n", "'no-such-secret' not found" },
        { "values.yaml", "password: \"\"  # tswap: db-pw:bogus\n", "Unknown marker" },
    };

    [Theory]
    [MemberData(nameof(RefusalCases))]
    public void RunFileToken_Refusals_WriteNothing(string file, string content, string expected)
    {
        if (file != "missing.yaml")
            WriteFile(file, content);
        WriteFile("good.yaml", ValuesYaml); // a good file first: nothing of it is written either

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@good.yaml}}", "-f", "{{@" + file + "}}");

        Assert.NotEqual(0, exit);
        Assert.Contains(expected, err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    [Fact]
    public void RunFileToken_BlocklistStillApplies()
    {
        WriteFile("f", ValuesYaml);

        var (exit, _, err) = Run("run", "sh", "-c", "cat {{@f}}");

        Assert.NotEqual(0, exit);
        Assert.Contains("'sh -c' runs inline code", err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    public static TheoryData<string> PrinterWords => new()
    {
        "cat", "echo", "printf", "tee", "base64", "base32", "basenc", "xxd", "od", "hexdump", "hd", "strings",
        "uuencode", "iconv", "cp", "mv", "dd", "rsync", "scp", "tar", "zip", "gzip", "bzip2", "xz",
        "zstd", "openssl", "gpg", "less", "more", "head", "tail", "nl", "sort", "uniq", "rev", "tac", "split", "ln",
        "certutil",
    };

    [Theory]
    [MemberData(nameof(PrinterWords))]
    public void RunFileToken_EncodersAndCopiersRefused(string word)
    {
        WriteFile("values.yaml", ValuesYaml);

        var (exit, _, err) = Run("run", "mytool", word, "{{@values.yaml}}");

        Assert.NotEqual(0, exit);
        Assert.Contains($"'{word}'", err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    [Theory]
    [InlineData("bash", "'bash'")]
    [InlineData("python3", "'python3'")]
    [InlineData(null, "program")]
    public void RunFileToken_FileAsProgramOrScriptRefused(string? program, string expected)
    {
        WriteFile("values.yaml", ValuesYaml);
        string[] command = program is null ? ["run", "{{@values.yaml}}"] : ["run", program, "{{@values.yaml}}"];

        var (exit, _, err) = Run(command);

        Assert.NotEqual(0, exit);
        Assert.Contains(expected, err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    [Fact]
    public void RunFileToken_EncodersAndCopiersRefused_FileNamedLikeAPrinter()
    {
        WriteFile("cat", ValuesYaml);

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@cat}}");

        Assert.NotEqual(0, exit);
        Assert.Contains("'cat'", err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    [Theory]
    [InlineData("env base64 {{@f}}", "'env'")]
    [InlineData("timeout 5 cat {{@f}}", "'cat'")]
    [InlineData("nice -n 10 cp {{@f}} /tmp/x", "'cp'")]
    [InlineData("env -u FOO base64 {{@f}}", "'env'")]
    [InlineData("xargs cat {{@f}}", "'xargs'")]
    [InlineData("busybox base64 {{@f}}", "'busybox'")]
    public void RunFileToken_WrappersLookedThrough(string command, string named)
    {
        WriteFile("f", ValuesYaml);

        var (exit, _, err) = Run(["run", .. command.Split(' ')]);

        Assert.NotEqual(0, exit);
        Assert.Contains(named, err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    [Theory]
    [InlineData("nice -n 10 helm template -f {{@f}}")]
    [InlineData("timeout 60 helm template -f {{@f}}")]
    public void RunFileToken_WrappersLookedThrough_HelmAllowed(string command)
    {
        WriteFile("f", ValuesYaml);
        string? seenCopy = null;
        _pty.During = argv => seenCopy = File.ReadAllText(CopyPath(argv));

        var (exit, _, err) = Run(["run", .. command.Split(' ')]);

        Assert.True(exit == 0, err);
        Assert.Equal(1, _pty.Starts);
        Assert.Equal(Apply.ApplySecrets(ValuesYaml, Db()), seenCopy);
    }

    // Review fix F15: a container image tag is not a :stream suffix, so python:3.12 or node:20 next to a {{@file}}
    // token is an image, not the interpreter (F12 had cut every word at its first ':').
    [Theory]
    [InlineData("python:3.12")]
    [InlineData("node:20")]
    public void RunFileToken_ImageTagIsNotAnInterpreter_Allowed(string image)
    {
        WriteFile("cfg.yaml", ValuesYaml);

        var (exit, _, err) = Run("run", "docker", "run", "-v", "{{@cfg.yaml}}:/c.yaml", image, "app");

        Assert.Null(Validation.GetFileTokenRefusal(["docker", "run", "-v", "{{@cfg.yaml}}:/c.yaml", image, "app"]));
        Assert.True(exit == 0, err);
        Assert.Equal(1, _pty.Starts);
        Assert.Equal(["docker", "run", "-v"], _pty.Argv![..3]);
        Assert.Equal(image, _pty.Argv[4]);
    }

    // 'install' copies files as the program, but as an argument it is Helm's headline subcommand, so
    // it is refused only as the program (owner decision 2026-11-07: helm install has to work).
    [Fact]
    public void RunFileToken_InstallAsArgumentAllowed()
    {
        WriteFile("values.yaml", ValuesYaml);
        string? copy = null;
        _pty.During = argv => copy = File.ReadAllText(CopyPath(argv));

        var (exit, _, err) = Run("run", "helm", "install", "app", "./chart", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Equal(["helm", "install", "app", "./chart", "-f"], _pty.Argv![..5]);
        Assert.Equal(Apply.ApplySecrets(ValuesYaml, Db()), copy);
    }

    [Theory]
    [InlineData("install {{@f}} /tmp/x")]
    [InlineData("nice -n 5 install {{@f}} /tmp/x")]
    [InlineData("timeout 5 install -m 600 {{@f}} /tmp/x")]
    [InlineData("/usr/bin/install {{@f}} /tmp/x")]
    [InlineData("find . -exec install {{@f}} /tmp/x ;")]
    [InlineData("find . -execdir install -m 644 {{@f}} /tmp/x +")]
    [InlineData("nice find . -ok /usr/bin/install {{@f}} /tmp/x ;")]
    [InlineData("find . -exec nice install {{@f}} /tmp/x ;")]
    [InlineData("find . -okdir install {{@f}} /tmp/x ;")]
    public void RunFileToken_InstallAsProgramRefused(string command)
    {
        WriteFile("f", ValuesYaml);

        var (exit, _, err) = Run(["run", .. command.Split(' ')]);

        Assert.NotEqual(0, exit);
        Assert.Contains("'install'", err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    // Brief T69 Task 2 (W26, W31): the walk lands on the command after a wrapper's '--' (and chrt's own second '--').
    [Theory]
    [InlineData("chroot", "--", "-d", "install", "{{@cfg}}")]
    [InlineData("chrt", "-o", "--", "--", "install", "{{@cfg}}")]
    public void RunFileToken_InstallAfterTheEndOfAWrappersOptions_Refused(params string[] argv)
    {
        var blocked = Validation.GetFileTokenRefusal(argv);

        Assert.NotNull(blocked);
        Assert.Equal("install", blocked.Program);
    }

    // #491: a wrapper run doesn't trust, with an option its table doesn't list: the option may take the next word, so
    // 'install' may be the program wherever it stands after it.
    [Theory]
    [InlineData("strace -P /etc install {{@f}} /tmp/x")]
    [InlineData("strace -f -P /etc install {{@f}} /tmp/x")]
    [InlineData("ltrace -n 2 install {{@f}} /tmp/x")]
    [InlineData("nsenter -S 0 install {{@f}} /tmp/x")]
    [InlineData("systemd-run --slice x install {{@f}} /tmp/x")]
    [InlineData("npx --registry r install {{@f}} /tmp/x")]
    [InlineData("bwrap --ro-bind / / /usr/bin/install {{@f}} /tmp/x")]
    [InlineData("xvfb-run -n 9 install {{@f}} /tmp/x")]
    [InlineData("sudo strace -P /etc install {{@f}} /tmp/x")]
    [InlineData("strace -P /etc nice -n 5 install {{@f}} /tmp/x")]
    [InlineData("find . -exec strace -P /etc install {{@f}} /tmp/x ;")]
    public void RunFileToken_InstallAfterAWrappersUnknownOption_Refused(string command)
    {
        var blocked = Validation.GetFileTokenRefusal(command.Split(' '));

        Assert.NotNull(blocked);
        Assert.Equal("install", blocked.Program);
        Assert.Contains("has an option tswap doesn't know", blocked.Reason);
    }

    // With options the table lists, or none, the command is where the walk finds it: 'helm install' behind them works.
    [Theory]
    [InlineData("strace helm install app ./chart -f {{@values.yaml}}")]
    [InlineData("strace -o trace.txt helm install app ./chart -f {{@values.yaml}}")]
    [InlineData("strace -- helm install app ./chart -f {{@values.yaml}}")]
    [InlineData("runuser -u app helm install app ./chart -f {{@values.yaml}}")]
    [InlineData("runuser --user=app helm install app ./chart -f {{@values.yaml}}")]
    [InlineData("npx serverless install -f {{@values.yaml}}")]
    [InlineData("npx -p serverless serverless install -f {{@values.yaml}}")]
    [InlineData("nice -n 5 helm install app ./chart -f {{@values.yaml}}")]
    public void RunFileToken_InstallAsArgumentBehindAWrapper_Allowed(string command) =>
        Assert.Null(Validation.GetFileTokenRefusal(command.Split(' ')));

    // #491: 'r' (R, on a file system that ignores case, or littler) counts as an interpreter only as the program; 'R' anywhere.
    [Theory]
    [InlineData("helm upgrade r ./chart -f {{@values.yaml}}")]
    [InlineData("helm upgrade app ./charts/r -f {{@values.yaml}}")]
    [InlineData("nice helm upgrade r ./chart -f {{@values.yaml}}")]
    [InlineData("mytool -f {{@r}}")]
    public void RunFileToken_LowerCaseRAsArgument_Allowed(string command) =>
        Assert.Null(Validation.GetFileTokenRefusal(command.Split(' ')));

    [Theory]
    [InlineData("r", "r script.R {{@values.yaml}}")]
    [InlineData("r", "/usr/bin/r script.R {{@values.yaml}}")]
    [InlineData("r", "nice -n 5 r script.R {{@values.yaml}}")]
    [InlineData("r", "find . -exec r script.R {{@values.yaml}} ;")]
    [InlineData("r", "strace -P /etc r script.R {{@values.yaml}}")]
    [InlineData("R", "R -f script.r {{@values.yaml}}")]
    [InlineData("R", "mytool R {{@values.yaml}}")]
    [InlineData("R", "mytool -f {{@R}}")]
    [InlineData("Rscript", "mytool Rscript {{@values.yaml}}")]
    public void RunFileToken_RAsTheProgram_Refused(string program, string command)
    {
        var blocked = Validation.GetFileTokenRefusal(command.Split(' '));

        Assert.NotNull(blocked);
        Assert.Equal(program, blocked.Program);
        Assert.Contains("is a shell or interpreter", blocked.Reason);
    }

    // The word check also sees what {{name}} tokens expand to, so a secret whose value
    // is 'base64' can't stand in for the program. The refusal doesn't repeat the value.
    [Theory]
    [InlineData("{{prog}} {{@values.yaml}}")]
    [InlineData("mytool {{prog}} {{@values.yaml}}")]
    [InlineData("mytool --pw={{db-pw}} {{prog}} {{@values.yaml}}")]
    public void RunFileToken_SubstitutedValueIsAPrinter_Refused(string command)
    {
        Ingest("prog", "base64");
        WriteFile("values.yaml", ValuesYaml);

        var (exit, _, err) = Run(["run", .. command.Split(' ')]);

        Assert.NotEqual(0, exit);
        Assert.Contains("the value of {{prog}}", err); // the token that made the word, by name
        Assert.DoesNotContain("{{db-pw}}", err);
        Assert.DoesNotContain("base64", err);
        Assert.DoesNotContain(Value, err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    // A word made by two tokens together is refused too, naming both tokens.
    [Theory]
    [InlineData("a", "ba", "b", "se64", "mytool {{a}}{{b}} {{@values.yaml}}")]
    [InlineData("w", "nice", "p", "install", "{{w}} {{p}} {{@values.yaml}} /tmp/x")]
    public void RunFileToken_WordFromTwoTokens_Refused(string first, string firstValue, string second, string secondValue, string command)
    {
        Ingest(first, firstValue);
        Ingest(second, secondValue);
        WriteFile("values.yaml", ValuesYaml);

        var (exit, _, err) = Run(["run", .. command.Split(' ')]);

        Assert.NotEqual(0, exit);
        Assert.Contains("{{" + first + "}}", err);
        Assert.Contains("{{" + second + "}}", err);
        Assert.DoesNotContain(secondValue, err);
        Assert.DoesNotContain($"'{firstValue}'", err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    [UnixNonRootFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void RunFileToken_UnreadableSourceRefused()
    {
        var path = WriteFile("values.yaml", ValuesYaml);
        File.SetUnixFileMode(path, UnixFileMode.None);

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.NotEqual(0, exit);
        Assert.Contains("Can't read 'values.yaml'", err);
        Assert.DoesNotContain("Unhandled", err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    // A path the OS can't take is a refusal naming the token, never an unhandled exception. NUL is
    // refused on every OS, so it is the case tested here; < > | " on Windows reach the same catch.
    // #474: the token is shown escaped, as every other printed name is (R24): no raw NUL or ESC on stderr.
    [Theory]
    [InlineData("bad\0name.yaml", "bad?name.yaml")]
    [InlineData("a\u001b[2Jb\0c.yaml", "a?[2Jb?c.yaml")]
    public void RunFileToken_InvalidPathRefused(string path, string shown)
    {
        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@" + path + "}}");

        Assert.NotEqual(0, exit);
        Assert.Contains($"'{{{{@{shown}}}}}' is not a valid path: ", err, StringComparison.Ordinal);
        Assert.DoesNotContain("\0", err, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b", err, StringComparison.Ordinal);
        Assert.DoesNotContain("Unhandled", err);
        Assert.DoesNotContain("   at ", err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    // #474 sweep: run's {{@file}} messages that name the token, the path, the OS's message or a marker read from the
    // file show it escaped (printable ASCII, as every other printed name is); the malformed and unknown-suffix token
    // refusals are in RunFileToken_EmptyOrNestedTokenRefused and RunToken_UnknownSuffix_ShownEscaped. A file name can
    // hold an ESC on Unix only (Windows refuses control characters in names), so the tests that create one are Unix only.
    // Review M-8: a missing file is created by nobody, so this one runs on Windows too, where opening a name with an ESC
    // may fail as an invalid name ("Can't read") rather than as a missing file.
    [Fact]
    public void RunFileToken_MissingFile_NamedEscaped()
    {
        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@mi\u001b[2Jss.yaml}}");

        Assert.NotEqual(0, exit);
        if (OperatingSystem.IsWindows())
            Assert.Matches(@"(File|Can't read) 'mi\?\[2Jss\.yaml' \(", err);
        else
        {
            Assert.Contains("File 'mi?[2Jss.yaml' (", err, StringComparison.Ordinal);
            Assert.Contains("mi?[2Jss.yaml) not found.", err, StringComparison.Ordinal);
        }
        Assert.DoesNotContain("\u001b", err, StringComparison.Ordinal);
        Assert.Equal(0, _pty.Starts);
    }

    [UnixFact("an ESC in a file name")]
    public void RunFileToken_NoMarkers_NamedEscaped()
    {
        WriteFile("pl\u001b[2Jain.yaml", "plain: text\n");

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@pl\u001b[2Jain.yaml}}");

        Assert.NotEqual(0, exit);
        Assert.Contains("'pl?[2Jain.yaml' has no '# tswap:' markers", err, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b", err, StringComparison.Ordinal);
        Assert.Equal(0, _pty.Starts);
    }

    [UnixNonRootFact("an ESC in a file name; a mode-0 file binds only a non-root user")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void RunFileToken_UnreadableSource_NamedEscaped_TheOsMessageToo()
    {
        var path = WriteFile("un\u001b[2Jread.yaml", ValuesYaml);
        File.SetUnixFileMode(path, UnixFileMode.None);

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@un\u001b[2Jread.yaml}}");

        Assert.NotEqual(0, exit);
        Assert.Contains("Can't read 'un?[2Jread.yaml' (", err, StringComparison.Ordinal);
        Assert.Contains("un?[2Jread.yaml' is denied.", err, StringComparison.Ordinal); // the OS's message names the path
        Assert.DoesNotContain("\u001b", err, StringComparison.Ordinal);
        Assert.Equal(0, _pty.Starts);
    }

    [UnixFact("an ESC in a file name")]
    public void RunFileToken_VerboseFoundFiles_NamedEscaped()
    {
        WriteFile("v\u001b[2Jals.yaml", ValuesYaml);

        var (exit, stdout, err) = Run("-v", "run", "helm", "template", "-f", "{{@v\u001b[2Jals.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Contains("Found files: v?[2Jals.yaml", stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b", stdout, StringComparison.Ordinal);
    }

    // Review M-7: a failed write of the filled copy is a refusal naming the copy escaped (its name is the source's), not
    // a raw IOException through the generic printer. The disk can't be made to fail here, so the copy's open is the seam.
    [UnixFact("an ESC in a file name")]
    public void RunFileToken_CopyWriteFails_RefusalNamesTheCopyEscaped()
    {
        WriteFile("wr\u001b[2Jite.yaml", ValuesYaml);
        _env = _env with { OpenCopy = (path, _) => throw new IOException($"No space left on device : '{path}'") };

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@wr\u001b[2Jite.yaml}}");

        Assert.NotEqual(0, exit);
        Assert.Contains("Couldn't write the filled copy ", err, StringComparison.Ordinal);
        Assert.Contains("wr?[2Jite.yaml: No space left on device : '", err, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b", err, StringComparison.Ordinal);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders()); // the folder is removed after the failed write
    }

    // Review r2 Mi-3: the refusal keeps the IO failure as its cause.
    [Fact]
    public void FilledFiles_CopyWriteFails_KeepsTheCause()
    {
        var failure = new IOException("disk full");
        using var files = new FilledFiles(_env with { OpenCopy = (_, _) => throw failure });

        var ex = Assert.Throws<TswapException>(() => files.Add(Path.Combine(_work, "values.yaml"), ValuesYaml));

        Assert.StartsWith("Couldn't write the filled copy ", ex.Message, StringComparison.Ordinal);
        Assert.Same(failure, ex.InnerException);
    }

    [Fact]
    public void RunFileToken_UnknownMarker_ShownEscaped()
    {
        WriteFile("values.yaml", "password: \"\"  # tswap: db-pw:bo\u001b[2Jgus\n");

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.NotEqual(0, exit);
        Assert.Contains("Unknown marker '# tswap: db-pw:bo?[2Jgus' (line 1)", err, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b", err, StringComparison.Ordinal);
        Assert.Equal(0, _pty.Starts);
    }

    // Short values: the plain form first, then base64 padded and unpadded (base64url equals base64
    // here), no empty form, and nothing throws.
    [Theory]
    [InlineData("a", new[] { "a", "YQ==", "YQ" })]
    [InlineData("ab", new[] { "a" + "b", "YWI=", "YWI" })]
    public void Redaction_ShortValue_AllItsForms(string value, string[] expected)
    {
        Assert.Equal(expected, Redaction.Variants(value));
    }

    [Fact]
    public void SubstituteAllTokensInArgs_NulValueIsATswapRefusal()
    {
        var ex = Assert.Throws<TswapException>(() => Validation.SubstituteAllTokensInArgs(
            ["cmd", "{{tok}}"], new Dictionary<string, string> { ["tok"] = "va\0lue" }, new Dictionary<string, string>()));
        Assert.Contains("'tok'", ex.Message);
    }

    [Theory]
    [InlineData("python3 x.py {{@f}}", "'python3'")]
    [InlineData("awk {print} {{@f}}", "'awk'")]
    [InlineData("sed y/a/A/ {{@f}}", "'sed'")]
    [InlineData("sh x.sh {{@f}}", "'sh'")]
    [InlineData("zsh x.sh {{@f}}", "'zsh'")]
    [InlineData("fish x.fish {{@f}}", "'fish'")]
    [InlineData("dash x.sh {{@f}}", "'dash'")]
    [InlineData("ksh x.sh {{@f}}", "'ksh'")]
    [InlineData("python x.py {{@f}}", "'python'")]
    [InlineData("python3.12 x.py {{@f}}", "'python3.12'")]
    [InlineData("perl x.pl {{@f}}", "'perl'")]
    [InlineData("ruby x.rb {{@f}}", "'ruby'")]
    [InlineData("node x.js {{@f}}", "'node'")]
    [InlineData("php x.php {{@f}}", "'php'")]
    [InlineData("pwsh x.ps1 {{@f}}", "'pwsh'")]
    [InlineData("powershell x.ps1 {{@f}}", "'powershell'")] // brief T49: now refused by the -File rule first
    [InlineData("powershell -File x.ps1 {{@f}}", "'powershell'")] // T49 lets it through; the file-token rule refuses
    [InlineData("cmd x.bat {{@f}}", "'cmd'")]
    [InlineData("lua x.lua {{@f}}", "'lua'")]
    [InlineData("gawk -f x.awk {{@f}}", "'gawk'")]
    [InlineData("mawk -f x.awk {{@f}}", "'mawk'")]
    [InlineData("helm template -f {{@f}} --post-renderer bash", "'bash'")]
    public void RunFileToken_InterpreterAnywhereRefused(string command, string named)
    {
        WriteFile("f", ValuesYaml);

        var (exit, _, err) = Run(["run", .. command.Split(' ')]);

        Assert.NotEqual(0, exit);
        Assert.Contains(named, err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    /// <summary>
    /// Review fix G3: <c>powershell -File x.ps1 {{@f}}</c> passes T49's -File rule, so it is the file-token rule that
    /// refuses it (a theory row of <see cref="RunFileToken_InterpreterAnywhereRefused"/> can't show which rule fired).
    /// </summary>
    [Fact]
    public void RunFileToken_PowerShellWithFile_IsRefusedByTheFileTokenRule()
    {
        WriteFile("f", ValuesYaml);

        var (exit, _, err) = Run(["run", "powershell", "-File", "x.ps1", "{{@f}}"]);

        Assert.NotEqual(0, exit);
        Assert.Contains("'powershell'", err);
        Assert.Contains("filled copy", err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    [UnixFact("an elevated Windows tswap is allowed (the per-user temp folder and the ACL keep it private)")]
    public void RunFileToken_AsRootRefused()
    {
        WriteFile("values.yaml", ValuesYaml);
        _env = _env with { EffectiveUid = () => 0 };

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.NotEqual(0, exit);
        Assert.Contains("as your own user", err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    [Theory]
    [InlineData(new[] { "true", "{{@}}" }, "{{@}}")]
    [InlineData(new[] { "true", "{{@va{lues}}" }, "{{@va{lues}}")]
    [InlineData(new[] { "true", "{{@values.yaml" }, "{{@values.yaml")]
    [InlineData(new[] { "helm", "upgrade", "app", "./chart", "-f", "{{@va{lues}}", "{{name}}" }, "{{@va{lues}}")]
    // #474 review I-2: the token is shown escaped (printable ASCII): no raw ESC, and no LF to forge a line.
    [InlineData(new[] { "true", "{{@va{l\u001b[2Jues}}" }, "{{@va{l?[2Jues}}")]
    [InlineData(new[] { "true", "{{@val\u001b[2Jues\nforged" }, "{{@val?[2Jues?forged")]
    public void RunFileToken_EmptyOrNestedTokenRefused(string[] command, string token)
    {
        var (exit, _, err) = Run(["run", .. command]);

        Assert.NotEqual(0, exit);
        Assert.Contains($"file token '{token}", err);
        var lines = err.ReplaceLineEndings("\n").Split('\n'); // review r2 I-1: Windows ends lines in CRLF
        Assert.Contains(lines, line => line.Contains($"file token '{token}'", StringComparison.Ordinal)
            && line.EndsWith("the path without braces.", StringComparison.Ordinal)); // one line, nothing forged
        Assert.DoesNotContain("\u001b", err, StringComparison.Ordinal);
        Assert.DoesNotContain("No {{tokens}}", err);
        Assert.DoesNotContain("not found", err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    // #474 review I-2: the unknown-suffix refusal shows the token escaped: no raw ESC, no LF to forge a line.
    [Fact]
    public void RunToken_UnknownSuffix_ShownEscaped()
    {
        var (exit, _, err) = Run("run", "true", "{{x:bo\u001b[2J\nforged}}");

        Assert.NotEqual(0, exit);
        var lines = err.ReplaceLineEndings("\n").Split('\n'); // review r2 I-1: Windows ends lines in CRLF
        Assert.Contains(lines, line => line.Contains("Unknown token '{{x:bo?[2J?forged}}': the suffixes are", StringComparison.Ordinal));
        Assert.DoesNotContain("\u001b", err, StringComparison.Ordinal);
        Assert.Equal(0, _pty.Starts);
    }

    // ------------------------------------------------------------------ signals

    [Fact]
    public void RunFileToken_InterruptRemovesFolder()
    {
        WriteFile("values.yaml", ValuesYaml);
        bool? copyStillThereAfterForwarding = null;
        _pty.During = argv =>
        {
            _signalHandler!(2); // SIGINT while the child runs
            Assert.True(_forwardedEvent.Wait(TimeSpan.FromSeconds(10)), "the signal reaches the child's process group");
            copyStillThereAfterForwarding = File.Exists(CopyPath(argv));
        };
        _pty.ExitCode = 1; // the child handled SIGINT and exited 1: its own code, not 128 + 2, is tswap's

        var (exit, _, _) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.Equal(1, exit);
        lock (_forwarded)
            Assert.Equal([2], _forwarded);
        Assert.True(copyStillThereAfterForwarding, "cleanup waits for the child to exit");
        Assert.Empty(RunFolders());
        Assert.Contains(_cleanup, s => s.Kind == CleanupKind.Zeroed);
    }

    // A child that ignores the forwarded SIGINT is killed once the grace period is over; the copy is
    // removed after it exits.
    [Fact]
    public void RunFileToken_ChildIgnoringSigint_KilledAfterGrace()
    {
        WriteFile("values.yaml", ValuesYaml);
        _env = _env with { ChildGrace = TimeSpan.FromMilliseconds(100) };
        bool? killed = null;
        _pty.During = _ =>
        {
            _signalHandler!(2);
            killed = SpinWait.SpinUntil(() => { lock (_forwarded) return _forwarded.Contains(9); }, TimeSpan.FromSeconds(10));
        };

        Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(killed, "the child is killed after the grace period");
        lock (_forwarded)
            Assert.Equal([2, 9], _forwarded);
        Assert.Empty(RunFolders());
        Assert.Contains(_cleanup, s => s.Kind == CleanupKind.Zeroed);
    }

    // An exception while the child runs (a failing PTY, say) still zeroes and removes the copy.
    [Fact]
    public void RunFileToken_ThrowMidRun_FolderRemoved()
    {
        WriteFile("values.yaml", ValuesYaml);
        string? copy = null;
        _pty.During = argv =>
        {
            copy = CopyPath(argv);
            throw new IOException("the PTY went away");
        };

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.NotEqual(0, exit);
        Assert.Contains("the PTY went away", err);
        Assert.NotNull(copy);
        Assert.False(File.Exists(copy));
        Assert.Empty(RunFolders());
        Assert.All(_onDiskAtZeroing[copy], b => Assert.Equal(0, b));
    }

    // The folder's .lock is held while the child runs, so a concurrent sweep never touches it.
    [Fact]
    public void RunFileToken_LockHeldWhileChildRuns()
    {
        WriteFile("values.yaml", ValuesYaml);
        bool? lockFree = null;
        _pty.During = argv =>
        {
            var lockPath = Path.Combine(RunFolderOf(CopyPath(argv)), ".lock");
            if (OperatingSystem.IsWindows())
            {
                try
                {
                    using var _ = new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                    lockFree = true;
                }
                catch (IOException)
                {
                    lockFree = false;
                }
                return;
            }
            using var stream = UnixLockFile.TryTake(lockPath, out var held);
            lockFree = stream is not null && !held;
        };

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.False(lockFree, "the lock is taken by the running tswap");
    }

    // The same file spelt in another case is one copy where the file system ignores case (macOS,
    // Windows) and two files, two copies, on Linux.
    [Fact]
    public void RunFileToken_CaseOfPathFollowsThePlatform()
    {
        WriteFile("values.yaml", ValuesYaml);
        var caseSensitive = OperatingSystem.IsLinux();
        if (caseSensitive)
            WriteFile("VALUES.YAML", ValuesYaml);

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}", "-f", "{{@VALUES.YAML}}");

        Assert.True(exit == 0, err);
        var copies = new[] { _pty.Argv![3], _pty.Argv[5] };
        Assert.Equal(caseSensitive ? 2 : 1, copies.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void RunFileToken_RedirectWithAFileTokenRefused()
    {
        WriteFile("f", ValuesYaml);

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@f}}", ">", "out.yaml");

        Assert.NotEqual(0, exit);
        Assert.Contains("Pipes and output redirection are not allowed", err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }

    /// <summary>#559: the SOPS recipe of docs/examples.md; the regular expression reaches the program as it is.</summary>
    [Fact]
    public void RunFileToken_APipeInsideAnArgument_Runs()
    {
        WriteFile("f.yaml", ValuesYaml);

        var (exit, _, err) = Run("run", "sops", "--encrypt", "--encrypted-regex", "^(data|stringData)$", "{{@f.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Equal("^(data|stringData)$", _pty.Argv![3]);
    }

    [UnixFact("the stat seam is Unix-only")]
    public void RunFileToken_SignalBeforeTheChildStarts_NoChildAndFolderRemoved()
    {
        WriteFile("values.yaml", ValuesYaml);
        // A signal that arrives once the folder exists but before the child starts: the stat seam
        // runs on the copy's subfolder, after the run folder was made.
        var fired = false;
        _env = _env with
        {
            Stat = path =>
            {
                if (!fired && Path.GetFileName(path) == "1")
                {
                    fired = true;
                    _signalHandler!(15);
                }
                return BrokerNative.LStat(path);
            },
        };

        var (exit, _, _) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(fired);
        Assert.Equal(128 + 15, exit);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
        Assert.Empty(_forwarded);
    }

    // The close/logoff handler can still be running (it waits for the killed child)
    // when the main thread, released by that kill, has finished Dispose. The handler must not fail, and
    // tswap exits with the child's code.
    [Fact]
    public async Task RunFileToken_ProcessEndingSignal_ConcurrentWithDispose()
    {
        WriteFile("values.yaml", ValuesYaml);
        using var killed = new ManualResetEventSlim();
        using var runFinished = new ManualResetEventSlim();
        _env = _env with
        {
            SignalEndsProcess = signal => signal == 1,
            SignalChildren = signal =>
            {
                if (signal == 9)
                {
                    killed.Set();
                    // Hold the handler here until the main thread is through Dispose.
                    Assert.True(runFinished.Wait(TimeSpan.FromSeconds(10)), "the run never finished");
                }
                return 1;
            },
        };
        Task? handler = null;
        _pty.During = _ =>
        {
            handler = Task.Run(() => _signalHandler!(1));
            Assert.True(killed.Wait(TimeSpan.FromSeconds(10)), "the handler never killed the child");
        };
        _pty.ExitCode = 7; // the killed child's code

        var (exit, _, _) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");
        runFinished.Set();

        await handler!.WaitAsync(TimeSpan.FromSeconds(10)); // throws if the handler failed or never returned
        Assert.Equal(7, exit);
        Assert.Empty(RunFolders());
    }

    // On Windows the console's close, logoff and shutdown events end tswap once the
    // handler returns, so the handler kills the child and cleans up before it returns.
    [Fact]
    public void RunFileToken_ProcessEndingSignal_CleansUpBeforeTheHandlerReturns()
    {
        WriteFile("values.yaml", ValuesYaml);
        _env = _env with { SignalEndsProcess = signal => signal == 1, ChildGrace = TimeSpan.FromMilliseconds(100) };
        bool? copyGoneWhenHandlerReturned = null;
        _pty.During = argv =>
        {
            var copy = CopyPath(argv);
            _signalHandler!(1);
            copyGoneWhenHandlerReturned = !File.Exists(copy);
        };

        Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(copyGoneWhenHandlerReturned, "the copy is removed inside the handler");
        lock (_forwarded)
            Assert.Contains(9, _forwarded);
        Assert.Empty(RunFolders());
    }

    // The end-of-run cleanup zeroes a copy only when it is still a regular file with that one name. A child that
    // replaced its copy with a symlink gets the link removed, never the file it leads to zeroed.
    [UnixNonRootFact("run with a {{@file}} token doesn't run as root")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void RunFileToken_CopyReplacedBySymlink_LinkRemoved_TargetUntouched()
    {
        WriteFile("values.yaml", ValuesYaml);
        var victim = Path.Combine(_tempDir, "victim.txt");
        File.WriteAllText(victim, "precious");
        var copy = "";
        _pty.During = argv =>
        {
            copy = CopyPath(argv);
            File.Delete(copy);
            File.CreateSymbolicLink(copy, victim);
        };

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Equal("precious", File.ReadAllText(victim));
        Assert.Null(new FileInfo(copy).LinkTarget);
        Assert.False(File.Exists(copy));
        Assert.Empty(RunFolders());
        Assert.DoesNotContain(_cleanup, s => s.Kind == CleanupKind.Zeroed);
        Assert.Contains(_cleanup, s => s.Kind == CleanupKind.Deleted && s.Path == copy);
    }

    // The same for a hard link: a copy replaced by another name of some other file is only unlinked.
    [UnixNonRootFact("run with a {{@file}} token doesn't run as root")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void RunFileToken_CopyReplacedByHardLink_OnlyUnlinked_OtherNameUntouched()
    {
        WriteFile("values.yaml", ValuesYaml);
        var victim = Path.Combine(_tempDir, "victim.txt");
        File.WriteAllText(victim, "precious");
        var copy = "";
        _pty.During = argv =>
        {
            copy = CopyPath(argv);
            File.Delete(copy);
            HardLink(victim, copy);
        };

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Equal("precious", File.ReadAllText(victim));
        Assert.Equal(1, FilledFilesNative.LinkCount(victim));
        Assert.Empty(RunFolders());
        Assert.DoesNotContain(_cleanup, s => s.Kind == CleanupKind.Zeroed);
    }

    // A copy the child gave a second name is only unlinked too, as the sweep does: that name keeps its content.
    [UnixNonRootFact("run with a {{@file}} token doesn't run as root")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void RunFileToken_CopyWithSecondHardLink_OnlyUnlinked_OtherNameUntouched()
    {
        WriteFile("values.yaml", ValuesYaml);
        var other = Path.Combine(_tempDir, "second-name.yaml");
        var filled = "";
        _pty.During = argv =>
        {
            var copy = CopyPath(argv);
            filled = File.ReadAllText(copy);
            HardLink(copy, other);
        };

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Contains(Value, filled);
        Assert.Equal(filled, File.ReadAllText(other));
        Assert.Empty(RunFolders());
        Assert.DoesNotContain(_cleanup, s => s.Kind == CleanupKind.Zeroed);
    }

    private static void HardLink(string existing, string newName)
    {
        using var ln = Process.Start("ln", [existing, newName])!;
        ln.WaitForExit();
        Assert.Equal(0, ln.ExitCode);
        Assert.Equal(2, FilledFilesNative.LinkCount(existing)); // a real hard link, or the test proves nothing
    }

    // The sweep only touches a stale folder that is the user's own 0700 one, and it
    // never zeroes through a hard link (it only unlinks it).
    [UnixFact("Unix modes and hard links")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void RunFileToken_SweepSkipsFolderOthersCanReadAndNeverZeroesThroughHardLinks()
    {
        var open = Path.Combine(_tmpRoot, "tswap-run-3333333333333333");
        var linked = Path.Combine(_tmpRoot, "tswap-run-4444444444444444");
        foreach (var dir in new[] { open, linked })
            Directory.CreateDirectory(Path.Combine(dir, "1"));
        File.WriteAllText(Path.Combine(open, "1", "values.yaml"), "left over");
        var victim = Path.Combine(_tempDir, "victim.txt");
        File.WriteAllText(victim, "precious");
        using (var ln = Process.Start("ln", [victim, Path.Combine(linked, "1", "values.yaml")])!)
        {
            ln.WaitForExit();
            Assert.Equal(0, ln.ExitCode);
        }
        Assert.Equal(2, FilledFilesNative.LinkCount(victim)); // a real hard link, or the last assert proves nothing
        File.SetUnixFileMode(open, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                                   | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        File.SetUnixFileMode(linked, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        foreach (var dir in new[] { open, linked })
            Directory.SetLastWriteTimeUtc(dir, DateTime.UtcNow.AddHours(-2));
        WriteFile("values.yaml", ValuesYaml);

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@values.yaml}}");

        Assert.True(exit == 0, err);
        Assert.Equal("left over", File.ReadAllText(Path.Combine(open, "1", "values.yaml")));
        Assert.False(Directory.Exists(linked), "a stale private folder is still removed");
        Assert.Equal("precious", File.ReadAllText(victim));
    }
}

/// <summary>
/// The pieces of <c>run</c>'s signal path that decide whom to signal, without
/// processes (fake snapshots and process groups).
/// </summary>
public sealed class RunFileTokenChildSelectionTests
{
    private static readonly DateTime TswapStart = new(2026, 11, 7, 10, 0, 0, DateTimeKind.Utc);

    // Windows: Toolhelp's parent ids go stale when a parent exits, and pids are
    // reused, so a candidate counts only when it was created after tswap.
    [Fact]
    public void RunFileToken_WindowsChildren_OnlyThoseCreatedAfterTswap()
    {
        (int Pid, int ParentPid)[] snapshot = [(100, 42), (101, 42), (102, 42), (103, 7), (104, 42)];
        Dictionary<int, DateTime?> starts = new()
        {
            [100] = TswapStart.AddSeconds(2),  // tswap's real child
            [101] = TswapStart.AddHours(-3),   // its parent was an earlier process that had pid 42 (pid reuse)
            [102] = null,                      // its start can't be read: not verifiable
            [103] = TswapStart.AddSeconds(5),  // someone else's child
            [104] = TswapStart,                // not later than tswap
        };

        var children = ChildProcesses.SelectWindowsChildren(snapshot, parent: 42, TswapStart, pid => starts[pid]);

        Assert.Equal([100], children);
    }

    // A child in tswap's own process group, when that group is the terminal's
    // foreground group, already got the terminal's SIGINT (Ctrl+C): never a second one.
    [Theory]
    [InlineData(500, 300, 2, 300, 1)]     // the child leads its own group (PTY): its group, even for SIGINT
    [InlineData(700, 300, 2, 300, -1)]    // in some other group it doesn't lead: the child alone
    [InlineData(300, 300, 2, null, -1)]   // shares tswap's group, no terminal: the child alone
    [InlineData(300, 300, 2, 999, -1)]    // shares tswap's group, which isn't in the foreground: the child alone
    [InlineData(300, 300, 2, 300, 0)]     // shares tswap's foreground group, SIGINT: already delivered
    [InlineData(300, 300, 3, 300, -1)]    // ... SIGQUIT is registered only on Windows (Ctrl+Break), where this rule isn't used: forwarded
    [InlineData(300, 300, 15, 300, -1)]   // ... SIGTERM never comes from the terminal: the child alone
    [InlineData(500, 500, 15, null, -1)]  // the child's pid is tswap's own (reused) group id: never -ownPgid, the child alone
    [InlineData(500, 500, 2, 500, 0)]     // ... and a SIGINT on that foreground group was already delivered
    public void RunFileToken_SignalTarget(int childPgid, int ownPgid, int signal, int? foreground, int expected)
    {
        // expected: 1 the child's group, -1 the child alone, 0 none ("already delivered").
        var target = ChildProcesses.Target(pid: 500, childPgid, ownPgid, signal, foreground);

        int? want = expected switch { 0 => null, -1 => 500, _ => -500 };
        Assert.Equal(want, target);
    }
}

/// <summary>
/// The real signal path of <c>run</c> with a file token: the built tswap gets SIGINT while its child
/// holds the filled copy, forwards it, waits for the child and removes the folder.
/// </summary>
[Trait("Category", "E2E")]
public sealed class RunFileTokenEndToEndTests(TswapBinaryFixture binary)
    : IClassFixture<TswapBinaryFixture>, IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "tswap-runfile-e2e-" + Guid.NewGuid().ToString("N")[..8]);

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, true);
    }

    private ProcessStartInfo Psi(string config, string xdg, params ReadOnlySpan<string> args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = binary.BinaryPath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            // Brief T48 (A4): tswap reads piped stdin as UTF-8 on every OS.
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            UseShellExecute = false,
            WorkingDirectory = _tempDir,
        };
        psi.Environment["TSWAP_TEST_KEY"] = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        psi.Environment["TSWAP_TEST_SUDO_BYPASS"] = "1";
        psi.Environment["TSWAP_CONFIG_DIR"] = config;
        psi.Environment["XDG_RUNTIME_DIR"] = xdg;
        foreach (var a in args)
            psi.ArgumentList.Add(a);
        return psi;
    }

    private void RunToEnd(ProcessStartInfo psi, string stdin = "")
    {
        using var p = Process.Start(psi)!;
        p.StandardInput.Write(stdin);
        p.StandardInput.Close();
        var err = p.StandardError.ReadToEndAsync();
        var stdout = p.StandardOutput.ReadToEndAsync();
        p.WaitForExit();
        Task.WaitAll(err, stdout);
        Assert.True(p.ExitCode == 0, err.Result);
    }

    // A child of pid named name (pgrep: Linux and macOS).
    private static bool HasChildNamed(int pid, string name)
    {
        using var pgrep = Process.Start(new ProcessStartInfo("pgrep", ["-P", pid.ToString(), "-x", name])
            { RedirectStandardOutput = true, UseShellExecute = false })!;
        pgrep.StandardOutput.ReadToEnd();
        pgrep.WaitForExit();
        return pgrep.ExitCode == 0;
    }

    [UnixFact("POSIX signals (Windows has Ctrl+C / Ctrl+Break, not SIGINT from another process)")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public async Task RunFileToken_RealSigint_RemovesFolder()
    {
        var config = Path.Combine(_tempDir, "config");
        var xdg = Path.Combine(_tempDir, "xdg");
        Directory.CreateDirectory(config);
        Directory.CreateDirectory(xdg);
        File.SetUnixFileMode(xdg, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var hold = Path.Combine(_tempDir, "hold");
        File.WriteAllText(hold, "#!/bin/sh\nexec sleep 30\n");
        File.SetUnixFileMode(hold, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        File.WriteAllText(Path.Combine(_tempDir, "values.yaml"), "password: \"\"  # tswap: db-pw\n");
        RunToEnd(Psi(config, xdg, "init", "--yubikey", "--no-recovery"));
        RunToEnd(Psi(config, xdg, "ingest", "db-pw"), "sigint-test-value");

        using var tswap = Process.Start(Psi(config, xdg, "run", hold, "{{@values.yaml}}"))!;
        tswap.StandardInput.Close();
        var stdout = tswap.StandardOutput.ReadToEndAsync();
        var stderr = tswap.StandardError.ReadToEndAsync();
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (!HasChildNamed(tswap.Id, "sleep"))
        {
            if (tswap.HasExited)
                Assert.Fail($"tswap exited early ({tswap.ExitCode}): {await stderr}");
            Assert.True(DateTime.UtcNow < deadline, "the child never started");
            await Task.Delay(50);
        }
        Assert.NotEmpty(Directory.EnumerateDirectories(xdg, "tswap-run-*"));

        using (var kill = Process.Start("kill", ["-INT", tswap.Id.ToString()]))
            kill.WaitForExit();

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await tswap.WaitForExitAsync(timeout.Token); // throws when tswap doesn't exit once its child has
        var printed = await stdout + await stderr;
        Assert.True(tswap.ExitCode == 130, $"exit {tswap.ExitCode}: {printed}");
        Assert.Empty(Directory.EnumerateDirectories(xdg, "tswap-run-*"));
    }
}
