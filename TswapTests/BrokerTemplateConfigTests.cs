using System.Net.Sockets;
using System.Text.Json;
using TswapCore;
using TswapCore.Broker;
using TswapCore.Broker.Templates;
using Xunit;
using static TswapTests.BrokerJson;

namespace TswapTests;

/// <summary>
/// Brief T9 item 1: the config model for templates (T9) and ssh keys (T10) in <c>broker.json</c>:
/// what validates and round-trips, what is refused (decisions 2 to 4), and that changing templates
/// needs sudo (decision 9). Templates are Linux only (bwrap); ssh keys validate everywhere the
/// broker runs.
/// </summary>
public class BrokerTemplateConfigTests : IDisposable
{
    private readonly string _root;

    public BrokerTemplateConfigTests()
    {
        var root = Path.Combine(Path.GetTempPath(), "tswap-tplcfg-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(root);
        _root = OperatingSystem.IsWindows() ? root : BrokerNative.RealPath(root) ?? root;
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(_root, (UnixFileMode)0b111_101_101);
        Directory.CreateDirectory(Work);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(Work, (UnixFileMode)0b111_101_101);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
            Directory.Delete(_root, true);
    }

    /// <summary>A folder a template may bind: this uid's, 0755, under a temp folder.</summary>
    private string Work => Path.Combine(_root, "work");

    /// <summary>A host context for this uid with no protected folders of its own.</summary>
    private static BrokerHostContext Host(uint? vaultUid = null, params string[] protectedPaths) =>
        new(vaultUid ?? BrokerHarness.MyUid, protectedPaths, [], []);

    /// <summary>A whole broker.json with one template (as JSON) and a socket that may call it.</summary>
    private static string WithTemplate(string templateJson, string socketTemplates = "\"deploy\"") => $$"""
        {
          "version": 1,
          "socket_dir": "/run/tswap-broker",
          "sockets": [ { "name": "lane1", "uid_only": true, "uids": ["100999"], "routes": [], "templates": [{{socketTemplates}}] } ],
          "routes": [],
          "templates": [ {{templateJson}} ]
        }
        """;

    /// <summary>A valid template, with any field replaced by <paramref name="overrides"/> (a JSON fragment of extra or replacing members).</summary>
    private string Template(string? argv = null, string? args = null, string? binds = null, string? cwd = null, string extra = "") => $$"""
        {
          "name": "deploy",
          "argv": {{argv ?? """["/usr/bin/git", "push", "origin", "{branch}"]"""}},
          "args": {{args ?? """{ "branch": { "pattern": "brief/[a-z0-9-]+", "max_length": 64 } }"""}},
          "binds": {{binds ?? $$"""[ { "path": {{J(Work)}}, "rw": true } ]"""}},
          "cwd": {{cwd ?? J(Work)}}
          {{extra}}
        }
        """;

    private BrokerPolicy Parse(string json, BrokerHostContext? host = null) => BrokerPolicy.Parse(json, host ?? Host());

    private void Refused(string json, string expected, BrokerHostContext? host = null)
    {
        var ex = Assert.Throws<BrokerConfigException>(() => Parse(json, host));
        Assert.Contains(expected, ex.Message);
    }

    // ------------------------------------------------------------------ round trip

    private string FullTemplate => Template(extra: """
        ,
          "env": { "PGPASSWORD": "{{db-pw}}", "PGHOST": "db.example" },
          "files": [ { "path": "/run/secrets/signing-key", "secret": "signing-key" } ],
          "network": "host",
          "limits": { "nproc": 32, "as_mib": 1024, "nofile": 128, "fsize_mib": 64 },
          "timeout_sec": 300,
          "max_output_bytes": 4096,
          "rate": 3
        """);

    [LinuxFact("templates are Linux only (bwrap)")]
    public void ValidTemplate_RoundTrips_AndCompiles()
    {
        var policy = Parse(WithTemplate(FullTemplate));
        var again = Parse(BrokerPolicy.Serialize(policy.Source));

        Assert.Equal(BrokerPolicy.Serialize(policy.Source), BrokerPolicy.Serialize(again.Source));
        var t = again.Templates["deploy"];
        Assert.Equal("/usr/bin/git", t.Program);
        Assert.Equal(["/usr/bin/git", "push", "origin", "brief/x-1"], t.BuildArgv(new Dictionary<string, string> { ["branch"] = "brief/x-1" }));
        Assert.Equal(["branch"], t.Args.Keys);
        Assert.Equal(64, t.Args["branch"].MaxLength);
        Assert.False(t.Args["branch"].AllowLeadingDash);
        Assert.Equal(BrokerTemplateNetwork.Host, t.Network);
        Assert.Equal(new BrokerTemplateLimits(32, 1024L << 20, 128, 64L << 20), t.Limits);
        Assert.Equal(TimeSpan.FromSeconds(300), t.Timeout);
        Assert.Equal(4096, t.MaxOutputBytes);
        Assert.Equal(3, t.Rate);
        Assert.Equal(["db-pw", "signing-key"], t.SecretNames.Order(StringComparer.Ordinal));
        Assert.Equal(Work, t.Cwd);
        var bind = Assert.Single(t.Binds);
        Assert.Equal((Work, true), (bind.Path, bind.Writable));
        Assert.Equal(["deploy"], again.Sockets["lane1"].Templates);
        Assert.Equal("/usr/bin/bwrap", again.BwrapPath);
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void Template_Defaults()
    {
        var t = Parse(WithTemplate(Template(binds: "[]", cwd: "null"))).Templates["deploy"];

        Assert.Equal(BrokerTemplateNetwork.None, t.Network);
        Assert.Equal(new BrokerTemplateLimits(64, 2048L << 20, 256, 256L << 20), t.Limits);
        Assert.Equal(TimeSpan.FromSeconds(120), t.Timeout);
        Assert.Equal(1L << 20, t.MaxOutputBytes);
        Assert.Equal(6, t.Rate);
        Assert.Equal("/tmp", t.Cwd);
        Assert.Empty(t.SecretNames);
    }

    [UnixFact("the broker is Unix only")]
    public void ValidSshKeys_RoundTrip_AndASocketListsThem()
    {
        const string json = """
            {
              "version": 1,
              "socket_dir": "/run/tswap-broker",
              "sockets": [ { "name": "lane1", "uid_only": true, "uids": ["100999"], "routes": [], "ssh_keys": ["github-deploy"] } ],
              "routes": [],
              "ssh_keys": [
                { "name": "github-deploy", "secret": "gh-ssh-key",
                  "allowed_host_keys": ["SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU", "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM"] }
              ]
            }
            """;
        var policy = BrokerPolicy.Parse(json);
        var again = BrokerPolicy.Parse(BrokerPolicy.Serialize(policy.Source));

        Assert.Equal(BrokerPolicy.Serialize(policy.Source), BrokerPolicy.Serialize(again.Source));
        var key = again.SshKeys["github-deploy"];
        Assert.Equal("gh-ssh-key", key.SecretName);
        Assert.Equal(["SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU", "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM"], key.AllowedHostKeys);
        Assert.Equal(["github-deploy"], again.Sockets["lane1"].SshKeys);
        Assert.Empty(again.Sockets["lane1"].Templates);
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void ASocketWithoutTemplatesOrSshKeys_AllowsNone()
    {
        var policy = Parse(WithTemplate(Template()).Replace(", \"templates\": [\"deploy\"]", ""));

        Assert.Single(policy.Templates);
        Assert.Empty(policy.Sockets["lane1"].Templates);
        Assert.Empty(policy.Sockets["lane1"].SshKeys);
    }

    // ------------------------------------------------------------------ refusals: secrets and placeholders

    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("""["/usr/bin/curl", "-H", "Authorization: {{api-key}}"]""")]
    [InlineData("""["/usr/bin/curl", "{{api-key}}"]""")]
    public void ASecretInArgv_IsRefused(string argv)
    {
        Refused(WithTemplate(Template(argv: argv, args: "{}")), "{{secret}}");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void ASecretInCwd_IsRefused()
    {
        Refused(WithTemplate(Template(cwd: J(Work + "/{{db-pw}}"))), "{{secret}}");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void ASecretInABind_IsRefused()
    {
        Refused(WithTemplate(Template(binds: $$"""[ { "path": {{J(Work + "/{{db-pw}}")}} } ]""", cwd: "null")), "{{secret}}");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void ASecretInAFilesPath_IsRefused()
    {
        Refused(WithTemplate(Template(extra: """, "files": [ { "path": "/run/secrets/{{k}}", "secret": "k" } ]""")), "{{secret}}");
    }

    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("""["{prog}", "x"]""", """{ "prog": { "pattern": "/usr/bin/[a-z]+" } }""")]
    [InlineData("""["/usr/bin/{prog}"]""", """{ "prog": { "pattern": "[a-z]+" } }""")]
    [InlineData("""["{{tool}}"]""", "{}")]
    [InlineData("""["/usr/bin/{{tool}}"]""", "{}")]
    public void APlaceholderOrSecretInArgv0_IsRefused(string argv, string args)
    {
        Refused(WithTemplate(Template(argv: argv, args: args)), "argv[0]");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void AnUndeclaredPlaceholder_IsRefused()
    {
        Refused(WithTemplate(Template(argv: """["/usr/bin/git", "push", "{remote}", "{branch}"]""")), "'remote' is not declared");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void AnUnusedDeclaredArgument_IsRefused()
    {
        Refused(WithTemplate(Template(args: """{ "branch": { "pattern": "x" }, "extra": { "pattern": "y" } }""")), "'extra' is declared but not used");
    }

    /// <summary>Row 1b's pins: templates and their arguments are looked up ordinally (a caller's "DEPLOY" or "Branch" is not "deploy" or "branch").</summary>
    [LinuxFact("templates are Linux only (bwrap)")]
    public void TemplateAndArgumentLookups_AreCaseSensitive()
    {
        var policy = Parse(WithTemplate(Template()));

        Assert.True(policy.Templates.ContainsKey("deploy"));
        Assert.False(policy.Templates.ContainsKey("DEPLOY"));
        var template = policy.Templates["deploy"];
        Assert.Null(BrokerRequestHandler.CheckTemplateArgs(template, new Dictionary<string, string> { ["branch"] = "brief/x" }));
        Assert.Equal("argument 'Branch' is not declared by this template",
            BrokerRequestHandler.CheckTemplateArgs(template, new Dictionary<string, string> { ["Branch"] = "brief/x" }));
    }

    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("""["git", "push"]""")]
    [InlineData("""["usr/bin/git", "push"]""")]
    [InlineData("""["./git", "push"]""")]
    [InlineData("""["/usr/bin/../bin/git", "push"]""")]
    [InlineData("""["/home/someone/git", "push"]""")]
    public void ARelativeOrOutsideTheSandboxArgv0_IsRefused(string argv)
    {
        Refused(WithTemplate(Template(argv: argv, args: "{}")), "argv[0]");
    }

    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("""["/usr/bin/sh", "-c", "git push origin {branch}"]""")]
    [InlineData("""["/usr/bin/python3", "-c", "print('{branch}')"]""")]
    [InlineData("""["/usr/bin/env", "git", "{branch}"]""")]
    [InlineData("""["/usr/bin/xargs", "{branch}"]""")]
    public void AnInlineCodeArgv_IsRefused(string argv)
    {
        Refused(WithTemplate(Template(argv: argv)), "inline");
    }

    // Brief T51 (A3, A15): templates use run's argv check, so wsl's shell mode is refused here too, and its exec mode loads.
    private const string WslArg = """{ "arg": { "pattern": "[a-z]+" } }""";

    [LinuxFact("templates are Linux only (bwrap)")]
    public void AWslArgvWithoutExec_IsRefused()
    {
        Refused(WithTemplate(Template(argv: """["/usr/bin/wsl", "./deploy.sh", "{arg}"]""", args: WslArg)),
            "'wsl' without -e (or --shell-type none) runs its command line through the Linux shell");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void AWslArgvWithExec_Loads()
    {
        var policy = Parse(WithTemplate(Template(argv: """["/usr/bin/wsl", "-e", "./deploy.sh", "{arg}"]""", args: WslArg)));

        Assert.Equal("/usr/bin/wsl", policy.Templates["deploy"].Program);
    }

    // Brief T67 (#445): a bash.exe at a program position is WSL's launcher under WSL2 (reached through interop), which runs
    // its command line through /bin/bash -c: refused by run's off-Windows rule, as run refuses it.
    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("""["/usr/bin/bash.exe", "./deploy.sh", "{arg}"]""", "'bash.exe' is a Windows program")]
    [InlineData("""["/mnt/c/Windows/System32/bash.exe", "./deploy.sh", "{arg}"]""", "'bash.exe' is a Windows program")]
    [InlineData("""["/mnt/c/Windows/System32/BASH.EXE", "./deploy.sh", "{arg}"]""", "'bash.exe' is a Windows program")]
    [InlineData("""["/usr/bin/bash.exe.", "./deploy.sh", "{arg}"]""", "'bash.exe' is a Windows program")]
    [InlineData("""["/usr/bin/timeout", "5", "/mnt/c/Windows/System32/bash.exe", "./deploy.sh", "{arg}"]""", "'bash.exe' is a Windows program")]
    [InlineData("""["/usr/bin/wsl", "-e", "bash.exe", "./deploy.sh", "{arg}"]""", "'wsl' runs 'bash.exe'")]
    [InlineData("""["/usr/bin/sudo.", "./deploy.sh", "{arg}"]""", "'sudo' written with quote characters")]
    public void AWslBashLauncherArgv_IsRefused(string argv, string expected)
    {
        Refused(WithTemplate(Template(argv: argv, args: WslArg)), expected);
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void ALinuxBashArgv_Loads()
    {
        var policy = Parse(WithTemplate(Template(argv: """["/usr/bin/bash", "./deploy.sh", "{arg}"]""", args: WslArg)));

        Assert.Equal("/usr/bin/bash", policy.Templates["deploy"].Program);
    }

    // ------------------------------------------------------------------ brief T68a: placeholders that choose the program

    // Brief T68a: every argument's pattern is [a-z0-9./ -]+ and allow_leading_dash false unless the row's spec says
    // otherwise. The spec is a '|'-separated list of "name", "name=pattern", either followed by " dash" (allow_leading_dash).
    private const string DefaultArgPattern = "[a-z0-9./ -]+";

    private static readonly System.Text.RegularExpressions.Regex ArgvPlaceholder =
        new(@"(?<!\{)\{([a-z0-9_-]{1,32})\}(?!\})", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static string[] ArgvOf(string argvJson) => JsonSerializer.Deserialize<string[]>(argvJson)!;

    private static string ArgsFor(string argvJson, string spec)
    {
        Dictionary<string, (string Pattern, bool Dash)> overrides = [];
        foreach (var item in spec.Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var dash = item.EndsWith(" dash", StringComparison.Ordinal);
            var body = dash ? item[..^" dash".Length] : item;
            var eq = body.IndexOf('=');
            overrides[eq < 0 ? body : body[..eq]] = (eq < 0 ? DefaultArgPattern : body[(eq + 1)..], dash);
        }
        var names = ArgvOf(argvJson).Skip(1).SelectMany(a => ArgvPlaceholder.Matches(a).Select(m => m.Groups[1].Value)).Distinct();
        var entries = names.Select(n =>
        {
            var (pattern, dash) = overrides.TryGetValue(n, out var o) ? o : (DefaultArgPattern, false);
            return $$"""{{J(n)}}: { "pattern": {{J(pattern)}}, "allow_leading_dash": {{(dash ? "true" : "false")}} }""";
        });
        return "{ " + string.Join(", ", entries) + " }";
    }

    // Brief T68a, the R and I rows: a placeholder where a caller's value could choose the program or the code that runs.
    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("R1", """["/usr/bin/timeout", "5", "{prog}", "./x"]""", 2)]
    [InlineData("R2", """["/usr/bin/sudo", "-u", "deploy", "{prog}"]""", 3)]
    [InlineData("R3", """["/usr/bin/sudo", "./bin/{tool}", "x"]""", 1)]
    [InlineData("R4", """["/usr/bin/nice", "-n", "5", "/usr/bin/timeout", "5", "{prog}"]""", 5)]
    [InlineData("R5", """["/usr/bin/find", ".", "-name", "x", "-exec", "{prog}", ";"]""", 5)]
    [InlineData("R6", """["/usr/bin/npx", "tool", "{a}"]""", 2)]
    [InlineData("R7", """["/usr/bin/docker", "run", "img", "deploy", "{a}"]""", 4)]
    [InlineData("R8", """["/usr/bin/uv", "--directory", "/x", "run", "{a}"]""", 4)]
    [InlineData("R9", """["/usr/bin/npm", "{sub}", "{a}"]""", 1)]
    [InlineData("R10", """["/usr/bin/taskset", "-c0-3", "./x", "{a}"]""", 3)]
    [InlineData("R11", """["/usr/bin/wsl", "-d", "{distro}", "-e", "./deploy.sh"]""", 2)]
    [InlineData("R174", """["/usr/bin/wsl", "-u", "{user}", "-e", "./deploy.sh"]""", 2)]
    [InlineData("R175", """["/usr/bin/wslg", "--shell-type", "none", "--cd", "{dir}", "--", "./deploy.sh"]""", 4)]
    [InlineData("R12", """["/usr/bin/wsl", "-e", "{prog}"]""", 2)]
    [InlineData("R13", """["/usr/bin/timeout", "{opt}", "5", "./deploy.sh"]""", 1, "opt dash")]
    [InlineData("R14", """["/usr/bin/find", ".", "-name", "{pat}"]""", 3, "pat dash")]
    [InlineData("R15", """["/usr/bin/sudo", "-{flag}", "./deploy.sh", "{a}"]""", 1)]
    [InlineData("R16", """["/usr/bin/uv", "tool", "run", "{x}"]""", 3)]
    [InlineData("R17", """["/usr/bin/docker", "container", "run", "img", "{cmd}"]""", 4)]
    [InlineData("R18", """["/usr/bin/npm", "install", "{pkg}"]""", 2)]
    [InlineData("R19", """["/usr/bin/sudo", "--chdir", "{d}", "./deploy.sh"]""", 2)]
    [InlineData("R20", """["/usr/bin/sudo", "-D{d}", "./deploy.sh"]""", 1)]
    [InlineData("R21", """["/usr/sbin/chroot", "{d}", "./deploy.sh"]""", 1)]
    [InlineData("R22", """["/usr/bin/prlimit", "--nproc=10", "{prog}"]""", 2)]
    [InlineData("R23", """["/usr/bin/setpriv", "--reuid=1000", "./deploy.sh", "{a}"]""", 3)]
    [InlineData("R24", """["/lib64/ld-linux-x86-64.so.2", "{prog}"]""", 1)]
    [InlineData("R25", """["/usr/bin/java", "-jar", "{j}"]""", 2)]
    [InlineData("R26", """["/usr/bin/ssh", "-o", "{opt}", "host"]""", 2)]
    [InlineData("R27", """["/usr/bin/ssh", "-o{opt}", "host"]""", 1)]
    [InlineData("R28", """["/usr/bin/ssh", "-F", "{cfg}", "host"]""", 2)]
    [InlineData("R29", """["/usr/bin/ssh", "-J", "{jump}", "host"]""", 2)]
    [InlineData("R30", """["/usr/bin/ssh", "-vI", "{lib}", "host"]""", 2)]
    [InlineData("R31", """["/usr/bin/ssh", "{x}"]""", 1, "x dash")]
    [InlineData("R32", """["/usr/bin/rsync", "-e", "{rsh}", "./src/", "host:/dst/"]""", 2)]
    [InlineData("R33", """["/usr/bin/rsync", "-a", "./src/", "{x}"]""", 3, "x dash")]
    [InlineData("R34", """["/usr/bin/qemu-x86_64", "{prog}"]""", 1)]
    [InlineData("R35", """["/lib/i386-linux-gnu/ld-2.31.so", "{prog}"]""", 1)]
    [InlineData("R36", """["/usr/bin/tmux", "new-session", "{cmd}"]""", 2)]
    [InlineData("R37", """["/usr/bin/sudo", "{v}={x}", "./deploy.sh"]""", 1)]
    [InlineData("R38", """["/usr/bin/sudo", "BRANCH={b}", "./deploy.sh"]""", 1)]
    [InlineData("R39", """["/bin/bash", "./x.sh", "{a}{b}"]""", 2, "a=x*|b dash")]
    [InlineData("R40", """["/usr/bin/pip", "install", "{pkg}"]""", 2)]
    [InlineData("R41", """["/usr/bin/awk", "-f", "prog.awk", "--file={x}", "data.txt"]""", 3)]
    [InlineData("R42", """["/usr/bin/awk", "-f", "prog.awk", "-i", "{x}"]""", 4)]
    [InlineData("R43", """["/usr/bin/expect", "-f", "s.exp", "-f", "{x}"]""", 4)]
    [InlineData("R46", """["/usr/bin/awk", "-f", "prog.awk", "{file}"]""", 3)]
    [InlineData("R47", """["/usr/bin/npx", "--package={pkg}", "tool"]""", 1)]
    [InlineData("R48", """["/usr/bin/systemd-run", "--property={p}", "./deploy.sh"]""", 1)]
    [InlineData("R49", """["/usr/bin/sudo", "run-{tool}", "x"]""", 1)]
    [InlineData("R50", """["/usr/bin/npm", "install", "--save-dev", "{pkg}"]""", 3)]
    [InlineData("R51", """["/usr/bin/npm", "view", "left-pad", "{pkg}"]""", 3)]
    [InlineData("R52", """["/usr/bin/uv", "tool", "list", "{x}"]""", 3)]
    [InlineData("R53", """["/usr/bin/poetry", "add", "requests", "{dep}"]""", 3)]
    [InlineData("R54", """["/usr/bin/kubectl", "get", "pods", "--kubeconfig={cfg}"]""", 3)]
    [InlineData("R55", """["/usr/bin/kubectl", "get", "pods", "--kubeconfig", "{cfg}"]""", 4)]
    [InlineData("R56", """["/usr/bin/kubectl", "scale", "--replicas", "{n}", "deploy/web"]""", 3)]
    [InlineData("R57", """["/usr/bin/doas", "-C", "{conf}", "./deploy.sh"]""", 2)]
    [InlineData("R58", """["/usr/bin/sshpass", "-e", "{prog}"]""", 2)]
    [InlineData("R59", """["/usr/bin/docker", "{sub}", "img"]""", 1)]
    [InlineData("R60", """["/usr/bin/docker", "container", "/x/run", "img", "{cmd}"]""", 4)]
    [InlineData("R61", """["/usr/bin/rsync", "-ae", "{rsh}", "./src/", "host:/dst/"]""", 2)]
    [InlineData("R62", """["/usr/bin/rsync", "./src/", "host:/dst/", "-avze", "{rsh}"]""", 4)]
    [InlineData("R63", """["/usr/bin/rsync", "--rsy", "{x}", "./src/", "host:/dst/"]""", 2)]
    [InlineData("R64", """["/usr/bin/rsync", "-avze{x}", "./src/", "host:/dst/"]""", 1)]
    [InlineData("R66", """["/usr/bin/php8.2", "{script}"]""", 1)]
    [InlineData("R67", """["/usr/bin/ruby3.1", "./x.rb", "{a}"]""", 2)]
    [InlineData("R68", """["/usr/bin/NODE22", "{f}"]""", 1)]
    [InlineData("R69", """["/usr/bin/command", "{a}", "-v"]""", 1)]
    [InlineData("R71", """["/usr/lib64/ld64.so.2", "{prog}"]""", 1)]
    [InlineData("R72", """["/usr/bin/bun", "add", "{pkg}"]""", 2)]
    [InlineData("R73", """["/usr/bin/bun", "run", "{x}"]""", 2)]
    [InlineData("R74", """["/usr/bin/bun", "x", "{pkg}"]""", 2)]
    [InlineData("R76", """["/usr/bin/pip3.11", "install", "{pkg}"]""", 2)]
    [InlineData("R77", """["/usr/bin/rsync", "--config", "{cfg}", "--daemon"]""", 2)]
    [InlineData("R78", """["/usr/bin/rsync", "--rsh={x}", "./src/", "host:/dst/"]""", 1)]
    [InlineData("R79", """["/usr/bin/rsync", "--remote-option={x}", "./src/", "host:/dst/"]""", 1)]
    [InlineData("R80", """["/usr/bin/R", "-f", "{f}"]""", 2)]
    [InlineData("R81", """["/usr/bin/php", "-S", "127.0.0.1:8000", "{router}"]""", 3)]
    [InlineData("R83", """["/lib/libc.so", "{prog}"]""", 1)]
    [InlineData("R84", """["/usr/bin/kubectl1.29", "get", "pods", "{name}"]""", 3)]
    [InlineData("R85", """["/usr/bin/python3.13t", "{script}"]""", 1)]
    [InlineData("R86", """["/usr/bin/python3.12-dbg", "./x.py", "{a}"]""", 2)]
    [InlineData("R87", """["/usr/bin/find", ".", "-exec", "./rotate", "{a}", ";", "{op}", "{tool}", "+"]""", 6, "op dash")]
    [InlineData("R88", """["/usr/bin/find", ".", "-exec", "./x", "{a}", "-delete", ";"]""", 4, "a=[;a-z]+")]
    [InlineData("R89", """["/usr/bin/find", "/srv", "{a}-{b}"]""", 2, "a=x*|b=[a-z]+")]
    [InlineData("R90", """["/usr/bin/sudo", "{a}-{b}", "./deploy.sh"]""", 1, "a=x*|b=[a-z]+")]
    [InlineData("R91", """["/usr/bin/docker", "build", "-f", "{f}", "."]""", 3)]
    [InlineData("R94", """["/usr/bin/kubectl", "set", "image", "deploy/x", "app={tag}"]""", 4)]
    [InlineData("R96", """["/usr/bin/oc", "rsh", "-c", "c", "pod/x", "{cmd}"]""", 5)]
    [InlineData("R97", """["/usr/bin/node", "--env-file", ".env", "{script}"]""", 3)]
    [InlineData("R98", """["/usr/bin/php", "--php-ini", "./php.ini", "{script}"]""", 3)]
    [InlineData("R100", """["/usr/bin/node", "--no-warnings", "./x.js", "{a}"]""", 3)]
    [InlineData("R102", """["/lib/libc.musl-x86_64.so.1", "{prog}"]""", 1)]
    [InlineData("R103", """["/usr/bin/rsync", "{a}e", "{rsh}", "./src/", "host:/dst/"]""", 1, "a=[a-z./-]* dash")]
    [InlineData("R104", """["/usr/bin/find", ".", "{a}", "-exec", "./x", ";"]""", 2, "a=[a-z-]* dash")]
    [InlineData("R105", """["/usr/bin/tclsh", "-encoding", "utf-8", "{script}"]""", 3)]
    [InlineData("R106", """["/usr/bin/fish", "-f", "somefeature", "{script}"]""", 3)]
    [InlineData("R107", """["/usr/bin/node", "--require", "./m.js", "--env-file", ".env", "{script}"]""", 5)]
    [InlineData("R108", """["/usr/bin/python3", "-W", "ignore", "--check-hash-based-pycs", "always", "{script}"]""", 5)]
    [InlineData("R109", """["/usr/bin/php", "-c", "ini", "--php-ini", "x", "{script}"]""", 5)]
    [InlineData("R110", """["/usr/bin/python3", "-u", "./x.py", "{a}"]""", 3)]
    [InlineData("R111", """["/usr/bin/qemu-system-x86_64", "-hda", "{img}"]""", 2)]
    [InlineData("R112", """["/usr/bin/rsync", "-e={x}", "./src/", "host:/dst/"]""", 1)]
    [InlineData("R113", """["/usr/bin/rsync", "-M--rsh={x}", "./src/", "host:/dst/"]""", 1)]
    [InlineData("R114", """["/usr/bin/sudo", "--chdir={d}", "./deploy.sh"]""", 1)]
    [InlineData("R115", """["/usr/bin/doas", "-C{c}", "./deploy.sh"]""", 1)]
    [InlineData("R116", """["/usr/bin/rsync", "--dparam", "{p}", "--daemon"]""", 2)]
    [InlineData("R117", """["/usr/bin/flock", "--start", "0", "/run/lock/deploy", "{cmd}"]""", 4)]
    [InlineData("R118", """["/usr/bin/chrt", "-f", "-P", "100", "99", "{cmd}"]""", 5)]
    [InlineData("R121", """["/usr/bin/wsl", "--unregister", "{name}"]""", 2)]
    [InlineData("R122", """["/usr/bin/wsl", "--export", "{name}", "./x.tar"]""", 2)]
    [InlineData("R123", """["/usr/bin/wsl", "--set-version", "{name}", "2"]""", 2)]
    [InlineData("R124", """["/usr/bin/rsync", "--dp", "{p}", "--daemon"]""", 2)]
    [InlineData("R125", """["/usr/bin/sudo", "-nu", "deploy", "./deploy.sh", "{a}"]""", 4)]
    [InlineData("R126", """["/usr/bin/sudo", "-B", "./deploy.sh", "{a}"]""", 3)]
    [InlineData("R129", """["/usr/bin/strace", "-b", "execve", "wsl", "-d", "{distro}", "-e", "./x"]""", 5)]
    [InlineData("R130", """["/usr/bin/xvfb-run", "-w", "3", "wsl", "--export", "{name}", "./x.tar"]""", 5)]
    [InlineData("R134", """["/usr/bin/podman", "unshare", "./x", "{a}"]""", 3)]
    [InlineData("R137", """["/usr/bin/kubectl", "edit", "deploy/x", "{field}"]""", 3)]
    [InlineData("R138", """["/usr/bin/oc", "new-app", "https://git.example/x", "{name}"]""", 3)]
    [InlineData("R141", """["/usr/bin/lxc", "file", "push", "./x", "{target}"]""", 4)]
    [InlineData("R146", """["/usr/bin/sudo", "-e", "./x", "{a}"]""", 3)]
    [InlineData("R147", """["/usr/bin/sudo", "-l", "x", "{a}"]""", 3)]
    [InlineData("R159", """["/usr/bin/oc", "login", "{server}"]""", 2)]
    [InlineData("R160", """["/usr/bin/find", "/srv", "{op}", "-name", "x", "-print"]""", 2, "op=[!a-z]+")]
    [InlineData("R161", """["/usr/bin/rsync", "-a", "--password-file={f}", "./src/", "host::mod/"]""", 2)]
    [InlineData("R162", """["/usr/bin/rsync", "-aT", "{dir}", "./src/", "host:/dst/"]""", 2)]
    [InlineData("R163", """["/usr/bin/find", "/srv", "-name", "x", "{op}", "-exec", "./rotate", "{}", ";"]""", 4, "op=[a-z,]+")]
    [InlineData("R164", """["/usr/bin/rsync", "-af", "{rule}", "./src/", "host:/dst/"]""", 2)]
    [InlineData("R165", """["/usr/bin/rsync", "--files-from={f}", "./src/", "host:/dst/"]""", 1)]
    [InlineData("R166", """["/usr/bin/rsync", "--copy-dest-per-dir", "{d}", "./src/", "host:/dst/"]""", 2)]
    [InlineData("R167", """["/usr/bin/rsync", "--rrsync-log-file", "{f}", "./src/", "host:/dst/"]""", 2)]
    [InlineData("R168", """["/usr/bin/rsync", "{a}--rsh={x}", "./src/", "host:/dst/"]""", 1, "a=x*")]
    [InlineData("R169", """["/usr/bin/rsync", "{a}-e={x}", "./src/", "host:/dst/"]""", 1, "a=x*")]
    [InlineData("R170", """["/usr/bin/kubectl", "get", "pods", "{a}--kubeconfig={cfg}"]""", 3, "a=x*")]
    [InlineData("R171", """["/usr/bin/ssh", "{a}-oProxyCommand={x}"]""", 1, "a=x*")]
    [InlineData("I1", """["/bin/bash", "{script}"]""", 1)]
    [InlineData("I2", """["/usr/bin/python3", "{m}"]""", 1)]
    [InlineData("I3", """["/usr/bin/python3", "-m", "{mod}"]""", 2)]
    [InlineData("I4", """["/usr/bin/node", "{f}"]""", 1)]
    [InlineData("I5", """["/usr/bin/perl", "{f}"]""", 1)]
    [InlineData("I6", """["/usr/bin/ruby", "{f}"]""", 1)]
    [InlineData("I7", """["/usr/bin/pwsh", "-File", "{f}"]""", 2)]
    [InlineData("I8", """["/usr/bin/awk", "-f", "{f}", "data.txt"]""", 2)]
    [InlineData("I9", """["/usr/bin/perl", "-M", "{mod}", "./x.pl"]""", 2)]
    [InlineData("I10", """["/usr/bin/sudo", "-u", "deploy", "/usr/bin/python3", "{s}"]""", 4)]
    [InlineData("I11", """["/usr/bin/timeout", "5", "/bin/bash", "{s}"]""", 3)]
    [InlineData("I12", """["/usr/bin/find", ".", "-exec", "/bin/bash", "{s}", ";"]""", 4)]
    [InlineData("I13", """["/usr/bin/pwsh", "-File", "./x.ps1", "{a}"]""", 3)]
    [InlineData("I14", """["/usr/bin/python3", "-m", "tool", "{a}"]""", 3)]
    [InlineData("I15", """["/usr/bin/awk", "-f", "prog.awk", "{opt}"]""", 3, "opt dash")]
    [InlineData("I16", """["/usr/bin/expect", "-f", "s.exp", "{opt}"]""", 3, "opt dash")]
    public void APlaceholderThatCouldChooseTheProgram_IsRefused(string row, string argv, int k, string args = "")
    {
        Assert.Matches("^[RI][0-9]+$", row); // a refused row (R or I), not a load row filed here by mistake
        var word = ArgvOf(argv)[k];
        Refused(WithTemplate(Template(argv: argv, args: ArgsFor(argv, args))), $"argv[{k}] ('{word}') holds a placeholder");
    }

    // Brief T68a, R101 and R131: the existing check (#105) decides first, with its own message.
    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("R101", """["/usr/bin/ssh", "host", "{cmd}"]""", "runs the command in a remote shell")]
    [InlineData("R131", """["/usr/bin/wsl", "-x", "{a}", "-e", "./x"]""", "an option or a value this check doesn't know")]
    // Brief T69 Task 1: moved from the refused theory; run's check now refuses them first.
    [InlineData("R44", """["/usr/bin/ssh", "-oProxyCommand={x}", "host"]""", "runs a command")]
    [InlineData("R45", """["/usr/bin/ssh", "-o", "ProxyCommand={x}", "host"]""", "runs a command")]
    [InlineData("R65", """["/usr/bin/ssh", "--", "-p", "{port}", "host"]""", "runs the command in a remote shell")]
    // Brief T69 Task 2: R70 and R128 moved from the refused theory; R172 new.
    [InlineData("R70", """["/usr/bin/sudo", "--chro", "{d}", "./deploy.sh"]""", "has an option tswap doesn't know")]
    [InlineData("R128", """["/usr/bin/sudo", "-u", "{user}"]""", "with no command starts a shell")]
    [InlineData("R172", """["/usr/bin/flock", "--start", "0", "/run/lock/x", "/bin/bash", "-c", "{code}"]""", "runs inline code")]
    // Brief T69 Task 3: R99 moved from the refused theory.
    [InlineData("R99", """["/usr/bin/fish", "-C", "echo", "{script}"]""", "runs inline code")]
    // Brief T69 Task 3, fix round 1: R173 new.
    [InlineData("R173", """["/bin/bash", "+c", "{code}"]""", "runs inline code")]
    // Brief T69 Task 4: R75 moved from the refused theory.
    [InlineData("R75", """["/usr/bin/jshell", "./x.jsh", "{f}"]""", "reads code from stdin")]
    public void APlaceholderTheExistingCheckRefuses_KeepsItsMessage(string row, string argv, string expected)
    {
        Assert.Matches("^R[0-9]+$", row); // an R row
        var ex = Assert.Throws<BrokerConfigException>(() => Parse(WithTemplate(Template(argv: argv, args: ArgsFor(argv, "")))));
        Assert.Contains(expected, ex.Message);
        Assert.DoesNotContain("holds a placeholder", ex.Message);
    }

    // Brief T68a, the L and IL rows: placeholders that can't choose the program or the code load.
    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("L1", """["/usr/bin/sudo", "-u", "deploy", "./deploy.sh", "{a}"]""")]
    [InlineData("L2", """["/usr/bin/timeout", "5", "./deploy.sh", "{a}"]""")]
    [InlineData("L3", """["/usr/bin/timeout", "{secs}", "./deploy.sh"]""")]
    [InlineData("L4", """["/usr/bin/sudo", "./deploy.sh", "{opt}"]""", "opt dash")]
    [InlineData("L5", """["/usr/bin/find", ".", "-exec", "./x", "{a}", ";"]""")]
    [InlineData("L6", """["/usr/bin/kubectl", "rollout", "restart", "deployment/{name}"]""")]
    [InlineData("L7", """["/usr/bin/git", "push", "origin", "{branch}"]""")]
    [InlineData("L8", """["/usr/bin/sudo", "-u", "{user}", "./deploy.sh"]""")]
    [InlineData("L9", """["/usr/bin/ssh", "-p", "{port}", "-l", "{user}", "-i", "/keys/id", "host"]""")]
    [InlineData("L10", """["/usr/bin/ssh", "{host}"]""")]
    [InlineData("L11", """["/usr/bin/rsync", "-a", "./src/", "host:/dst/{dir}"]""")]
    [InlineData("L12", """["/usr/bin/curl", "-sS", "https://example.org/{path}"]""")]
    [InlineData("L13", """["/bin/bash", "./x.sh", "--name={who}", "{who}"]""")]
    [InlineData("L14", """["/bin/bash", "./x.sh", "--to={branch}"]""")]
    [InlineData("L15", """["/usr/bin/ssh", "--", "{host}"]""")]
    [InlineData("L16", """["/usr/bin/python3.12", "./x.py", "{a}"]""")]
    [InlineData("L17", """["/usr/bin/find", ".", "-name", "{pat}", "-exec", "./x", "{a}", ";"]""")]
    [InlineData("L18", """["/usr/bin/kubectl", "get", "pods", "-l", "app=x", "{name}"]""")]
    [InlineData("L19", """["/usr/bin/python3.13t", "./x.py", "{a}"]""")]
    [InlineData("L20", """["/bin/bash", "--", "./x.sh", "{a}"]""")]
    [InlineData("L21", """["/usr/bin/find", ".", "-name", "{pat}"]""", "pat=x*")]
    [InlineData("L22", """["/usr/bin/flock", "-w", "5", "/run/lock/x", "./deploy.sh", "{a}"]""")]
    [InlineData("L23", """["/usr/bin/sudo", "-n", "./deploy.sh", "{a}"]""")]
    [InlineData("L24", """["/usr/bin/sudo", "-nE", "-u", "deploy", "./deploy.sh", "{a}"]""")]
    [InlineData("L25", """["/usr/bin/curl", "wsl", "{a}"]""")]
    [InlineData("L26", """["/usr/bin/docker", "image", "inspect", "{img}"]""")]
    [InlineData("L27", """["/usr/bin/kubectl", "config", "use-context", "{ctx}"]""")]
    [InlineData("L28", """["/usr/bin/sudo", "-h", "{host}", "./deploy.sh"]""")]
    [InlineData("L29", """["/usr/bin/rsync", "-a", "--exclude", "{pat}", "./src/", "host:/dst/"]""")]
    [InlineData("L30", """["/usr/bin/ssh", "-i", "/keys/id_{n}", "host"]""")]
    [InlineData("L31", """["/usr/bin/sudo", "-c", "default", "./deploy.sh", "{a}"]""")] // was R119 (T69: sudo's -c takes a value)
    [InlineData("L32", """["/bin/bash", "-o", "pipefail", "./x.sh", "{a}"]""")] // brief T69 Task 3
    [InlineData("L33", """["/bin/sh", "-o", "errexit", "./x.sh", "{a}"]""")] // brief T69 Task 3
    [InlineData("L34", """["/usr/bin/php", "-f", "/srv/deploy.php"]""")] // brief T69 Task 4, fix round 1
    [InlineData("IL1", """["/bin/bash", "./deploy.sh", "{a}"]""")]
    [InlineData("IL2", """["/usr/bin/python3", "-W", "ignore", "./x.py", "{a}"]""")]
    [InlineData("IL4", """["/usr/bin/sudo", "/usr/bin/node", "./x.js", "{a}"]""")]
    [InlineData("IL5", """["/usr/bin/find", ".", "-exec", "/bin/bash", "./x.sh", "{a}", ";"]""")]
    public void APlaceholderThatCantChooseTheProgram_Loads(string row, string argv, string args = "")
    {
        Assert.Matches("^I?L[0-9]+$", row); // a load row (L or IL), not a refused row filed here by mistake
        var policy = Parse(WithTemplate(Template(argv: argv, args: ArgsFor(argv, args))));

        Assert.Equal(ArgvOf(argv)[0], policy.Templates["deploy"].Program);
    }

    /// <summary>#491: the interpreters <c>run</c> learnt later, under every name: a placeholder after their script is refused.</summary>
    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("luajit")]
    [InlineData("raku")]
    [InlineData("rakudo")]
    [InlineData("perl6")]
    [InlineData("groovy")]
    [InlineData("coffee")]
    [InlineData("ts-node")]
    [InlineData("ts-node-script")]
    [InlineData("ts-script")]
    [InlineData("ts-node-cwd")]
    [InlineData("ts-node-esm")]
    [InlineData("ts-node-transpile-only")]
    [InlineData("tsx")]
    public void APlaceholderAfterALaterInterpreter_IsRefused(string program) =>
        APlaceholderThatCouldChooseTheProgram_IsRefused("R491", $$"""["/usr/bin/{{program}}", "./x", "{a}"]""", 2);

    [LinuxFact("templates are Linux only (bwrap)")]
    public void Coffee_AsAnArgument_Loads() =>
        APlaceholderThatCantChooseTheProgram_Loads("L491", """["/usr/bin/mytool", "deploy", "coffee", "-f", "{v}"]""");

    /// <summary>Brief T70 T3: every container fact true (the same value as <c>BrokerCheckTests</c>'), so <c>Check</c>'s start checks pass.</summary>
    private static readonly BrokerContainerHost AllFacts = new()
    {
        IsLinux = () => true,
        PeerPidfdAvailable = () => true,
        ReadOwnCgroup = () => "0::/a.service\n"u8.ToArray(),
        SelinuxEnabled = () => true,
    };

    /// <summary>Brief T70 T3: the rows of one T68a theory, read by reflection (a missing optional argument is "").</summary>
    private static List<(string Row, string Argv, string Spec)> RowsOf(string method, int specIndex)
    {
        var info = typeof(BrokerTemplateConfigTests).GetMethod(method)!;
        return [.. info.GetCustomAttributes(typeof(InlineDataAttribute), false).Cast<InlineDataAttribute>()
            .SelectMany(a => a.GetData(info))
            .Select(d => ((string)d[0], (string)d[1], specIndex >= 0 && d.Length > specIndex ? (string)d[specIndex] : ""))];
    }

    /// <summary>Writes <paramref name="json"/> as broker.json (0600) into a fresh 0700 folder and returns the folder.</summary>
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private string FreshBrokerFolder(string json)
    {
        var dir = Path.Combine(_root, "cfg-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        File.SetUnixFileMode(dir, (UnixFileMode)0b111_000_000);
        var path = BrokerConfigFile.PathIn(dir);
        File.WriteAllText(path, json);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return dir;
    }

    // Brief T70 T3: broker check agrees with serve's load on every T68a row, and names each refused template of one file.
    [LinuxFact("templates are Linux only (bwrap)")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void EveryT68aRow_CheckAgreesWithLoad()
    {
        var refused = RowsOf(nameof(APlaceholderThatCouldChooseTheProgram_IsRefused), 3)
            .Concat(RowsOf(nameof(APlaceholderTheExistingCheckRefuses_KeepsItsMessage), -1)).ToList();
        var loading = RowsOf(nameof(APlaceholderThatCantChooseTheProgram_Loads), 2);
        // Floors (the counts at 9889c6d): coverage can't drop silently.
        Assert.True(refused.Count >= 160, $"{refused.Count} refused rows, fewer than 160");
        Assert.True(loading.Count >= 34, $"{loading.Count} loading rows, fewer than 34");

        foreach (var (row, argv, spec, expectRefused) in refused.Select(r => (r.Row, r.Argv, r.Spec, true))
                     .Concat(loading.Select(r => (r.Row, r.Argv, r.Spec, false))))
        {
            var dir = FreshBrokerFolder(WithTemplate(Template(argv: argv, args: ArgsFor(argv, spec))));
            string? loadMessage = null;
            try
            {
                BrokerConfigFile.Load(DirectoryOwnerMatcher.Default, dir, host: Host());
            }
            catch (BrokerConfigException ex)
            {
                loadMessage = ex.Message;
            }

            var check = BrokerConfigFile.Check(DirectoryOwnerMatcher.Default, dir, Host(), AllFacts);

            Assert.True(expectRefused == (loadMessage is not null), $"row {row}: Load {(loadMessage is null ? "loaded" : "refused: " + loadMessage)}");
            Assert.True(check.Loads == (loadMessage is null), $"row {row}: Check says Loads={check.Loads}, Load says {loadMessage ?? "loads"}");
            if (loadMessage is not null)
                Assert.True(check.Problems.Contains(loadMessage), $"row {row}: Load's message is not among Check's problems: {string.Join(" | ", check.Problems)}");
        }

        // One file holding every refused row as template r<i>, called by no socket: each named, in file order.
        var templates = refused.Select((r, i) => Template(argv: r.Argv, args: ArgsFor(r.Argv, r.Spec))
            .Replace("\"name\": \"deploy\"", $"\"name\": \"r{i}\"", StringComparison.Ordinal)).ToList();
        var expected = templates.Select(t => Assert.Throws<BrokerConfigException>(() => Parse(WithTemplate(t, socketTemplates: ""))).Message).ToList();
        var combined = FreshBrokerFolder(WithTemplate(string.Join(", ", templates), socketTemplates: ""));

        var all = BrokerConfigFile.Check(DirectoryOwnerMatcher.Default, combined, Host(), AllFacts);

        Assert.False(all.Loads);
        Assert.Equal(expected, all.Problems);
    }

    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("(?i)brief/.*")]
    [InlineData("brief/(?s:.*)")]
    public void AnInlineOptionGroupInAPattern_IsRefused(string pattern)
    {
        Refused(WithTemplate(Template(args: $$"""{ "branch": { "pattern": {{J(pattern)}} } }""")), "inline option");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void APattern_IsAnchoredAtBothEnds_InvariantWithATimeout()
    {
        var arg = Parse(WithTemplate(Template(args: """{ "branch": { "pattern": "a|b" } }"""))).Templates["deploy"].Args["branch"];

        Assert.Matches(arg.Pattern, "a");
        Assert.DoesNotMatch(arg.Pattern, "ab");
        Assert.DoesNotMatch(arg.Pattern, "xa");
        Assert.DoesNotMatch(arg.Pattern, "a\n");
        Assert.Equal(System.Text.RegularExpressions.RegexOptions.CultureInvariant, arg.Pattern.Options);
        Assert.Equal(TimeSpan.FromMilliseconds(100), arg.Pattern.MatchTimeout);
    }

    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("""{ "X": "a\u0000b" }""", "control")]
    [InlineData("""{ "X": "a\nb" }""", "control")]
    [InlineData("""{ "PATH": "/x" }""", "PATH")]
    [InlineData("""{ "LD_PRELOAD": "/x.so" }""", "LD_")]
    [InlineData("""{ "1BAD": "x" }""", "variable name")]
    [InlineData("""{ "X": "pre-{{k}}" }""", "{{secret}}")]
    public void ABadEnvEntry_IsRefused(string env, string expected)
    {
        Refused(WithTemplate(Template(extra: $", \"env\": {env}")), expected);
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void AControlCharacterInAnArgvLiteral_IsRefused()
    {
        Refused(WithTemplate(Template(argv: """["/usr/bin/git", "pu\u0000sh", "{branch}"]""")), "control");
    }

    // ------------------------------------------------------------------ refusals: binds and cwd

    [LinuxFact("templates are Linux only (bwrap)")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void AGroupWritableBind_IsRefused()
    {
        Parse(WithTemplate(Template())); // the positive: 0755 passes
        File.SetUnixFileMode(Work, (UnixFileMode)0b111_111_101);

        Refused(WithTemplate(Template()), "writable by group or others");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void ABindOwnedByAnotherUser_IsRefused()
    {
        Parse(WithTemplate(Template()), Host(BrokerHarness.MyUid)); // the positive: the vault user's own
        Refused(WithTemplate(Template()), "owned by uid", Host(BrokerHarness.MyUid + 1));
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void ABindBelowAGroupWritableFolder_IsRefused()
    {
        var inner = Path.Combine(Work, "inner");
        Directory.CreateDirectory(inner);
        File.SetUnixFileMode(inner, (UnixFileMode)0b111_101_101);
        var binds = $$"""[ { "path": {{J(inner)}} } ]""";
        Parse(WithTemplate(Template(binds: binds, cwd: J(inner))));
        File.SetUnixFileMode(Work, (UnixFileMode)0b111_111_101);

        Refused(WithTemplate(Template(binds: binds, cwd: J(inner))), "writable by group or others");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void ASymlinkedBind_IsCheckedAtItsTarget()
    {
        var target = Path.Combine(Work, "target");
        Directory.CreateDirectory(target);
        File.SetUnixFileMode(target, (UnixFileMode)0b111_101_101);
        var link = Path.Combine(_root, "link");
        File.CreateSymbolicLink(link, target);
        var binds = $$"""[ { "path": {{J(link)}} } ]""";
        var t = Parse(WithTemplate(Template(binds: binds, cwd: "null"))).Templates["deploy"];
        Assert.Equal(target, Assert.Single(t.Binds).Path); // bound (and checked) at the resolved target

        File.SetUnixFileMode(target, (UnixFileMode)0b111_111_111);
        Refused(WithTemplate(Template(binds: binds, cwd: "null")), "writable by group or others");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void ACwdOutsideTheBinds_IsRefused()
    {
        Directory.CreateDirectory(Path.Combine(Work, "sub"));
        Parse(WithTemplate(Template(cwd: J(Path.Combine(Work, "sub"))))); // inside: fine

        Refused(WithTemplate(Template(cwd: J(_root))), "cwd");
        Refused(WithTemplate(Template(cwd: J(Work + "x"))), "cwd");
        Refused(WithTemplate(Template(cwd: "\"/etc\"")), "cwd");
    }

    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("/dev")]
    [InlineData("/dev/null")]
    [InlineData("/dev/shm")]
    [InlineData("/proc/self")]
    [InlineData("/proc")]
    [InlineData("/sys")]
    [InlineData("/sys/class")]
    [InlineData("/run")]
    public void ABindAtOrUnderDevProcSysOrRun_IsRefused(string path)
    {
        if (!Path.Exists(path))
            return; // not on this host
        Refused(WithTemplate(Template(binds: $$"""[ { "path": {{J(path)}} } ]""", cwd: "null")), "may not");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void ADeviceNodeReachedThroughASymlink_IsRefused()
    {
        var link = Path.Combine(Work, "null");
        File.CreateSymbolicLink(link, "/dev/null");

        Refused(WithTemplate(Template(binds: $$"""[ { "path": {{J(link)}} } ]""", cwd: "null")), "may not");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void AFifoOrSocketBind_IsRefused()
    {
        var socketPath = Path.Combine(Work, "s.sock");
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(socketPath));

        Refused(WithTemplate(Template(binds: $$"""[ { "path": {{J(socketPath)}} } ]""", cwd: "null")), "regular file or a folder");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void AMissingBind_IsRefused()
    {
        Refused(WithTemplate(Template(binds: $$"""[ { "path": {{J(Path.Combine(Work, "nope"))}} } ]""", cwd: "null")), "does not exist");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void ARelativeBind_IsRefused()
    {
        Refused(WithTemplate(Template(binds: """[ { "path": "work" } ]""", cwd: "null")), "absolute");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void AProtectedFolder_ItsParentsAndItsContents_AreRefused_ByDeviceAndInode()
    {
        var vault = Path.Combine(Work, "vault");
        var inside = Path.Combine(vault, "records");
        Directory.CreateDirectory(inside);
        File.SetUnixFileMode(vault, (UnixFileMode)0b111_101_101);
        File.SetUnixFileMode(inside, (UnixFileMode)0b111_101_101);
        var sibling = Path.Combine(Work, "deploy");
        Directory.CreateDirectory(sibling);
        File.SetUnixFileMode(sibling, (UnixFileMode)0b111_101_101);
        var alias = Path.Combine(_root, "alias");
        File.CreateSymbolicLink(alias, vault);
        var host = Host(null, vault);

        string Bind(string p) => WithTemplate(Template(binds: $$"""[ { "path": {{J(p)}} } ]""", cwd: "null"));
        Parse(Bind(sibling), host); // a sibling folder is fine

        Refused(Bind(vault), "vault", host);
        Refused(Bind(Work), "vault", host);    // above it
        Refused(Bind(inside), "vault", host);  // below it
        Refused(Bind(alias), "vault", host);   // another name for it
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void AHardLinkToAProtectedFile_IsRefused()
    {
        var config = Path.Combine(Work, "cfg");
        Directory.CreateDirectory(config);
        File.SetUnixFileMode(config, (UnixFileMode)0b111_101_101);
        var brokerJson = Path.Combine(config, "broker.json");
        File.WriteAllText(brokerJson, "{}");
        File.SetUnixFileMode(brokerJson, (UnixFileMode)0b110_100_100);
        var other = Path.Combine(Work, "other");
        Directory.CreateDirectory(other);
        File.SetUnixFileMode(other, (UnixFileMode)0b111_101_101);
        var hardLink = Path.Combine(other, "innocent.json");
        Assert.Equal(0, TswapTests.BrokerTemplateTestNative.Link(brokerJson, hardLink));
        var plain = Path.Combine(other, "plain.json");
        File.WriteAllText(plain, "{}");
        File.SetUnixFileMode(plain, (UnixFileMode)0b110_100_100);
        var host = Host(null, brokerJson);

        string Bind(string p) => WithTemplate(Template(binds: $$"""[ { "path": {{J(p)}} } ]""", cwd: "null"));
        Parse(Bind(plain), host);
        Refused(Bind(hardLink), "vault", host);
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void TheSocketDir_IsProtected()
    {
        var sockets = Path.Combine(Work, "sockets");
        Directory.CreateDirectory(sockets);
        File.SetUnixFileMode(sockets, (UnixFileMode)0b111_001_001);
        var json = WithTemplate(Template(binds: $$"""[ { "path": {{J(sockets)}} } ]""", cwd: "null"))
            .Replace("\"/run/tswap-broker\"", J(sockets));

        Refused(json, "vault");
    }

    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("/etc")]
    [InlineData("/")]
    public void SudoConfigurationAndTheRoot_AreRefused(string path)
    {
        Refused(WithTemplate(Template(binds: $$"""[ { "path": {{J(path)}} } ]""", cwd: "null")), "vault");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void TheVaultUsersHome_IsRefused_ButAFolderInsideItIsNot()
    {
        var host = new BrokerHostContext(BrokerHarness.MyUid, [], [Work], []); // Work plays the home folder
        var inside = Path.Combine(Work, "deploy");
        Directory.CreateDirectory(inside);
        File.SetUnixFileMode(inside, (UnixFileMode)0b111_101_101);

        Parse(WithTemplate(Template(binds: $$"""[ { "path": {{J(inside)}} } ]""", cwd: "null")), host);
        Refused(WithTemplate(Template(binds: $$"""[ { "path": {{J(Work)}} } ]""", cwd: "null")), "home", host);
        Refused(WithTemplate(Template(binds: $$"""[ { "path": {{J(_root)}} } ]""", cwd: "null")), "home", host);
    }

    // ------------------------------------------------------------------ refusals: files, ranges, names

    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("/tmp/key")]
    [InlineData("/run/secrets")]
    [InlineData("/run/secrets/")]
    [InlineData("/run/secrets/../passwd")]
    [InlineData("/run/secretsx/key")]
    [InlineData("run/secrets/key")]
    public void AFilesPathOutsideRunSecrets_IsRefused(string path)
    {
        Refused(WithTemplate(Template(extra: $$""", "files": [ { "path": {{J(path)}}, "secret": "k" } ]""")), "/run/secrets/");
    }

    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("\"timeout_sec\": 0", "timeout_sec")]
    [InlineData("\"timeout_sec\": 3601", "timeout_sec")]
    [InlineData("\"max_output_bytes\": 0", "max_output_bytes")]
    [InlineData("\"max_output_bytes\": 67108865", "max_output_bytes")]
    [InlineData("\"rate\": 0", "rate")]
    [InlineData("\"rate\": -1", "rate")]
    [InlineData("\"limits\": { \"nproc\": 65 }", "nproc")]
    [InlineData("\"limits\": { \"nproc\": 0 }", "nproc")]
    [InlineData("\"limits\": { \"as_mib\": 2049 }", "as_mib")]
    [InlineData("\"limits\": { \"nofile\": 257 }", "nofile")]
    [InlineData("\"limits\": { \"fsize_mib\": 257 }", "fsize_mib")]
    [InlineData("\"network\": \"bridge\"", "network")]
    public void OutOfRangeSettings_AreRefused(string member, string expected)
    {
        Refused(WithTemplate(Template(extra: ", " + member)), expected);
    }

    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("\"timeout_sec\": 1")]
    [InlineData("\"timeout_sec\": 3600")]
    [InlineData("\"max_output_bytes\": 1")]
    [InlineData("\"max_output_bytes\": 67108864")]
    [InlineData("\"rate\": 1")]
    [InlineData("\"limits\": { \"nproc\": 64, \"as_mib\": 2048, \"nofile\": 256, \"fsize_mib\": 256 }")]
    public void SettingsAtTheEdgesOfTheirRange_AreAccepted(string member)
    {
        Parse(WithTemplate(Template(extra: ", " + member)));
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void ADuplicateTemplateName_IsRefused()
    {
        var t = Template();
        Refused(WithTemplate(t + ", " + t), "defined twice");
    }

    [LinuxTheory("templates are Linux only (bwrap)")]
    [InlineData("_hidden", "reserved")]
    [InlineData("Deploy", "invalid")]
    public void ATemplateNameBreakingTheNamingRules_IsRefused(string name, string expected)
    {
        Refused(WithTemplate(Template().Replace("\"deploy\"", J(name)), J(name)), expected);
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void ASocketListingAnUnknownTemplateOrSshKey_IsRefused()
    {
        Refused(WithTemplate(Template(), "\"deploy\", \"nope\""), "'nope'");
        Refused(WithTemplate(Template()).Replace("\"templates\": [\"deploy\"]", "\"ssh_keys\": [\"nokey\"], \"templates\": [\"deploy\"]"), "'nokey'");
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void UnknownTemplateFields_AreRefused()
    {
        Refused(WithTemplate(Template(extra: ", \"shell\": true")), "can't be read");
    }

    [UnixTheory("the broker is Unix only")]
    [InlineData("\"sha256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU\"")]   // the prefix is case-sensitive
    [InlineData("\"SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU=\"")]  // padded
    [InlineData("\"SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOq\"")]   // too short
    [InlineData("\"SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqUU\"")] // too long
    [InlineData("\"SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvC!qU\"")]  // not base64
    [InlineData("\"MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48\"")]
    [InlineData("\"\"")]
    public void ABadSshKeyFingerprint_IsRefused(string fingerprint)
    {
        var json = $$"""
            { "version": 1, "sockets": [], "routes": [],
              "ssh_keys": [ { "name": "k", "secret": "key", "allowed_host_keys": [{{fingerprint}}] } ] }
            """;
        var ex = Assert.Throws<BrokerConfigException>(() => BrokerPolicy.Parse(json));
        Assert.Contains("SHA256:", ex.Message);
    }

    [UnixTheory("the broker is Unix only")]
    [InlineData("""{ "name": "k", "secret": "key", "allowed_host_keys": [] }""", "allowed_host_keys")]
    [InlineData("""{ "name": "k", "secret": "{{key}}", "allowed_host_keys": ["SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"] }""", "secret")]
    [InlineData("""{ "name": "_k", "secret": "key", "allowed_host_keys": ["SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"] }""", "reserved")]
    public void OtherBadSshKeys_AreRefused(string key, string expected)
    {
        var ex = Assert.Throws<BrokerConfigException>(() => BrokerPolicy.Parse($$"""{ "version": 1, "sockets": [], "routes": [], "ssh_keys": [ {{key}} ] }"""));
        Assert.Contains(expected, ex.Message);
    }

    [UnixFact("the broker is Unix only")]
    public void ADuplicateSshKeyName_IsRefused()
    {
        const string key = """{ "name": "k", "secret": "key", "allowed_host_keys": ["SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"] }""";
        var ex = Assert.Throws<BrokerConfigException>(() => BrokerPolicy.Parse($$"""{ "version": 1, "sockets": [], "routes": [], "ssh_keys": [ {{key}}, {{key}} ] }"""));
        Assert.Contains("defined twice", ex.Message);
    }

    [UnixFact("the broker is Unix only")]
    public void ABwrapPathThatIsNotAbsolute_IsRefused()
    {
        var ex = Assert.Throws<BrokerConfigException>(() => BrokerPolicy.Parse("""{ "version": 1, "bwrap_path": "bwrap", "sockets": [], "routes": [] }"""));
        Assert.Contains("bwrap_path", ex.Message);
    }

    // ------------------------------------------------------------------ the CLI (decision 9)

    [UnixNonRootFact("the broker is Unix only, and RequireSudo lets root through, so its refusal can only be seen as a user")]
    public void WithoutSudo_TemplateChangesAreRefused_AndNothingIsWritten()
    {
        using var m = new FleetMachine("tplcfg");
        var file = Path.Combine(_root, "deploy.json");
        File.WriteAllText(file, Template());
        m.Sudo = false;

        foreach (var args in new[] { new[] { "broker", "template", "add", file }, ["broker", "template", "remove", "deploy"] })
        {
            var (exit, _, err) = m.Run("", args);
            Assert.NotEqual(0, exit);
            Assert.Contains("requires", err);
        }
        Assert.False(File.Exists(BrokerConfigFile.PathIn(m.Dir)));
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void Sudo_TemplateAdd_AndASocketAllowingIt_LoadAsWritten_AndRemoveRefusesWhileInUse()
    {
        using var m = new FleetMachine("tplcfg");
        var file = Path.Combine(_root, "deploy.json");
        File.WriteAllText(file, Template());

        m.Ok("", "broker", "template", "add", file);
        m.Ok("", "broker", "socket", "add", "lane1", "--uids", "100999", "--templates", "deploy", "--socket-dir", "/run/tswap-broker", "--uid-only");

        var policy = BrokerConfigFile.Load(DirectoryOwnerMatcher.Default, m.Dir);
        Assert.Equal("/usr/bin/git", policy.Templates["deploy"].Program);
        Assert.Equal(["deploy"], policy.Sockets["lane1"].Templates);
        Assert.Empty(policy.Sockets["lane1"].Routes);

        var (exit, _, err) = m.Run("", "broker", "template", "add", file);
        Assert.NotEqual(0, exit);
        Assert.Contains("already exists", err);
        (exit, _, err) = m.Run("", "broker", "template", "remove", "deploy");
        Assert.NotEqual(0, exit);
        Assert.Contains("lane1", err);

        m.Ok("", "broker", "socket", "remove", "lane1");
        m.Ok("", "broker", "template", "remove", "deploy");
        Assert.Empty(BrokerConfigFile.Load(DirectoryOwnerMatcher.Default, m.Dir).Templates);
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    public void Sudo_AnInvalidTemplate_IsRefused_AndNothingIsWritten()
    {
        using var m = new FleetMachine("tplcfg");
        var file = Path.Combine(_root, "deploy.json");
        File.WriteAllText(file, Template(argv: """["/usr/bin/curl", "{{api-key}}"]""", args: "{}"));

        var (exit, _, err) = m.Run("", "broker", "template", "add", file);

        Assert.NotEqual(0, exit);
        Assert.Contains("{{secret}}", err);
        Assert.False(File.Exists(BrokerConfigFile.PathIn(m.Dir)));
    }

    [LinuxFact("templates are Linux only (bwrap)")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void TheVaultFolderOfTheMachine_IsProtected_WhenAddingATemplate()
    {
        using var m = new FleetMachine("tplcfg");
        var dir = BrokerNative.RealPath(m.Dir)!;
        File.SetUnixFileMode(dir, (UnixFileMode)0b111_101_101);
        var file = Path.Combine(_root, "deploy.json");
        File.WriteAllText(file, Template(binds: $$"""[ { "path": {{J(dir)}} } ]""", cwd: "null"));

        var (exit, _, err) = m.Run("", "broker", "template", "add", file);

        Assert.NotEqual(0, exit);
        Assert.Contains("vault", err);
    }
}

/// <summary>libc calls the template tests need and .NET doesn't expose.</summary>
internal static class BrokerTemplateTestNative
{
    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "link")]
    public static extern int Link(string existing, string newPath);
}
