using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// #491 item 2: <c>run</c> checks irb, luajit, raku, groovy, coffee, ts-node and tsx as it checks the other interpreters: code
/// on the command line or from stdin is refused, a script is run. The option tables name the parsers they were read from.
/// </summary>
public sealed class MoreInterpreterTests
{
    [Theory]
    // irb is a console, also with a file.
    [InlineData("irb")]
    [InlineData("irb", "script.rb")]
    [InlineData("bundle", "exec", "irb", "script.rb")]
    [InlineData("luajit")]
    [InlineData("luajit", "-")]
    [InlineData("luajit", "-e", "print('{{x}}')")]
    [InlineData("luajit", "-eprint(1)", "{{x}}")]
    [InlineData("luajit", "-l", "mod", "-e", "print(1)", "{{x}}")]
    [InlineData("luajit", "-O3", "-e", "print(1)", "{{x}}")]
    [InlineData("luajit", "-i", "s.lua", "{{x}}")]
    [InlineData("luajit", "-be", "print('{{x}}')", "-")]
    [InlineData("luajit", "-bl", "s.lua")]
    [InlineData("luajit", "-jdump", "s.lua", "{{x}}")]
    [InlineData("luajit", "-j", "v", "s.lua", "{{x}}")]
    [InlineData("luajit", "-q", "s.lua", "{{x}}")]
    [InlineData("raku")]
    [InlineData("raku", "-e", "say '{{x}}'.flip")]
    [InlineData("raku", "-Ilib", "-e", "say 1", "{{x}}")]
    [InlineData("raku", "-I", "lib", "-e", "say 1", "{{x}}")]
    [InlineData("raku", "-ne", ".say", "{{x}}")]
    [InlineData("raku", "--e", "say '{{x}}'")]
    [InlineData("raku", "--e=say '{{x}}'")]
    [InlineData("raku", "-M", "Test; say '{{x}}'.flip", "s.raku")]
    [InlineData("raku", "-p", "s.raku", "{{x}}")]
    [InlineData("raku", "--target=ast", "s.raku", "{{x}}")]
    [InlineData("raku", "--repl-mode=process", "{{x}}")]
    [InlineData("perl6", "-e", "say '{{x}}'")]
    [InlineData("rakudo", "-e", "say '{{x}}'")]
    [InlineData("groovy", "-e", "println '{{x}}'.reverse()")]
    [InlineData("groovy", "-eprintln(1)", "{{x}}")]
    [InlineData("groovy", "-de", "println 1", "{{x}}")]
    [InlineData("groovy", "-cp", "lib", "-e", "println 1", "{{x}}")] // -cp isn't -c with the value p
    [InlineData("groovy", "-classpath", "lib", "-e", "println 1", "{{x}}")]
    [InlineData("groovy", "-cp=lib", "-e", "println 1", "{{x}}")]
    [InlineData("groovy", "-pa", "-e", "println 1", "{{x}}")]
    [InlineData("groovy", "-D", "a=b", "-e", "println 1", "{{x}}")]
    [InlineData("groovy", "-n", "s.groovy", "{{x}}")]
    [InlineData("groovy", "-i", ".bak", "s.groovy", "{{x}}")]
    [InlineData("groovy", "-l", "8080", "s.groovy", "{{x}}")]
    [InlineData("groovy", "https://example.com/s.groovy", "{{x}}")]
    [InlineData("groovy", "@args", "{{x}}")]
    [InlineData("groovy", "-Dgroovy.starter.configscripts=/dev/stdin", "s.groovy", "{{x}}")]
    [InlineData("groovy", "--define", "groovy.starter.configscripts=x.groovy", "s.groovy", "{{x}}")]
    [InlineData("groovy", "--configscript", "/dev/stdin", "s.groovy", "{{x}}")]
    [InlineData("coffee")]
    [InlineData("coffee", "-e", "console.log '{{x}}'")]
    [InlineData("coffee", "-be", "console.log '{{x}}'")]
    [InlineData("coffee", "--eval", "console.log '{{x}}'")]
    [InlineData("coffee", "-r", "mod", "-e", "1", "{{x}}")]
    [InlineData("coffee", "-s")]
    [InlineData("coffee", "--stdio")]
    [InlineData("coffee", "--nodejs", "-e console.log(1)", "s.coffee", "{{x}}")]
    [InlineData("coffee", "-p", "s.coffee", "{{x}}")]
    [InlineData("coffee", "--tokens", "s.coffee", "{{x}}")]
    [InlineData("ts-node")]
    [InlineData("ts-node", "-e", "console.log('{{x}}')")]
    [InlineData("ts-node", "-pe", "'{{x}}'")]
    [InlineData("ts-node", "--eval=console.log('{{x}}')")]
    [InlineData("ts-node", "-r", "mod", "-e", "1", "{{x}}")]
    [InlineData("ts-node", "-P", "tsconfig.json", "-e", "1", "{{x}}")]
    [InlineData("ts-node", "--project", "tsconfig.json", "-e", "1", "{{x}}")]
    [InlineData("ts-node", "-O", "{\"module\":\"commonjs\"}", "-e", "1", "{{x}}")]
    [InlineData("ts-node", "--dir", "src", "--print", "'{{x}}'")]
    [InlineData("ts-node", "-r", "data:text/javascript,1", "s.ts", "{{x}}")]
    [InlineData("ts-node", "--evil", "s.ts", "{{x}}")]
    [InlineData("ts-node-esm", "-e", "1", "{{x}}")]
    [InlineData("npx", "ts-node", "-e", "console.log('{{x}}')")]
    [InlineData("tsx")]
    [InlineData("tsx", "-e", "console.log('{{x}}')")]
    [InlineData("tsx", "-p", "'{{x}}'")]
    [InlineData("tsx", "--print", "'{{x}}'")]
    [InlineData("tsx", "--eval:console.log(1)", "{{x}}")]
    [InlineData("tsx", "--tsconfig", "tsconfig.json", "-e", "1", "{{x}}")]
    [InlineData("tsx", "--no-cache", "-e", "1", "{{x}}")]
    [InlineData("tsx", "--import", "data:text/javascript,1", "s.ts", "{{x}}")]
    [InlineData("tsx", "watch")]
    [InlineData("tsx", "watch", "-e", "1", "{{x}}")]
    [InlineData("tsx", "watch", "--include", "x", "-e", "1", "{{x}}")]
    [InlineData("npx", "tsx", "-e", "console.log('{{x}}')")]
    public void CodeOnTheCommandLineOrFromStdin_IsRefused(params string[] command) =>
        Assert.NotNull(Validation.GetBlockedInvocation(command));

    // One row for each option whose value names code or settings, and for each way in that another option's refusal would hide.
    [Theory]
    [InlineData("ruby", "irb", "s.rb")]
    [InlineData("-i' runs inline code", "luajit", "-i", "s.lua")]
    [InlineData("'-jdump'", "luajit", "-jdump", "s.lua")]
    [InlineData("-I", "raku", "-I", "/dev/stdin", "s.raku", "{{x}}")]
    [InlineData("-I", "raku", "-Idata:x,y", "s.raku", "{{x}}")]
    [InlineData("'-n'", "raku", "-n", "s.raku", "{{x}}")]
    [InlineData("'-n'", "groovy", "-n", "s.groovy", "{{x}}")]
    [InlineData("@args", "groovy", "-cp", "@args", "s.groovy", "{{x}}")]
    [InlineData("@args", "groovy", "-D", "@args", "s.groovy", "{{x}}")]
    [InlineData("@args", "groovy", "--encoding", "@args", "s.groovy", "{{x}}")]
    [InlineData("a://h/s.groovy", "groovy", "a://h/s.groovy", "{{x}}")]
    [InlineData("c://h/s.groovy", "groovy", "c://h/s.groovy", "{{x}}")]
    [InlineData("--configscript", "groovy", "--configscript=/dev/stdin", "s.groovy", "{{x}}")]
    [InlineData("-i' runs inline code", "coffee", "-i", "s.coffee", "{{x}}")]
    [InlineData("--interactive", "coffee", "--interactive", "s.coffee", "{{x}}")]
    [InlineData("-r", "coffee", "-r", "/dev/stdin", "s.coffee", "{{x}}")]
    [InlineData("--require", "coffee", "--require", "/dev/stdin", "s.coffee", "{{x}}")]
    [InlineData("-i' runs inline code", "ts-node", "-i", "s.ts", "{{x}}")]
    [InlineData("--interactive", "ts-node", "--interactive", "s.ts", "{{x}}")]
    [InlineData("-r", "ts-node", "-r", "/dev/stdin", "s.ts", "{{x}}")]
    [InlineData("-P", "ts-node", "-P", "/dev/stdin", "s.ts", "{{x}}")]
    [InlineData("-C", "ts-node", "-C", "data:x,y", "s.ts", "{{x}}")]
    [InlineData("--require", "ts-node", "--require", "/dev/stdin", "s.ts", "{{x}}")]
    [InlineData("--project", "ts-node", "--project", "/dev/stdin", "s.ts", "{{x}}")]
    [InlineData("--compiler", "ts-node", "--compiler", "data:x,y", "s.ts", "{{x}}")]
    [InlineData("--transpiler", "ts-node", "--transpiler", "/dev/stdin", "s.ts", "{{x}}")]
    [InlineData("--tsconfig", "tsx", "--tsconfig", "/dev/stdin", "s.ts", "{{x}}")]
    [InlineData("empty script name", "tsx", "", "{{x}}")]
    [InlineData("empty script name", "tsx", "watch", "", "{{x}}")]
    [InlineData("empty script name", "node", "", "{{x}}")] // these three read stdin, tried for real
    [InlineData("empty script name", "node", "--run", "", "{{x}}")]
    [InlineData("empty script name", "node", "--run=", "{{x}}")]
    [InlineData("empty script name", "tsx", "--run", " ", "{{x}}")]
    [InlineData("empty script name", "ruby", "", "{{x}}")]
    [InlineData("empty script name", "perl", "", "{{x}}")]
    public void ItIsRefusedForTheReasonNamed(string fragment, params string[] command)
    {
        var blocked = Validation.GetBlockedInvocation(command);
        Assert.NotNull(blocked);
        Assert.Equal(command[0], blocked.Program);
        Assert.Contains(fragment.Trim('\''), blocked.Reason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("ts-node", "--cwd")]
    [InlineData("ts-node", "--dir")]
    [InlineData("ts-node", "--compilerOptions")]
    [InlineData("ts-node", "--compiler-options")]
    [InlineData("ts-node", "--ignoreDiagnostics")]
    [InlineData("ts-node", "--ignore-diagnostics")]
    [InlineData("ts-node", "--ignore")]
    [InlineData("ts-node", "--scopeDir")]
    [InlineData("ts-node", "--scope-dir")]
    [InlineData("ts-node", "--experimentalSpecifierResolution")]
    [InlineData("ts-node", "--experimental-specifier-resolution")]
    [InlineData("ts-node", "-I")]
    [InlineData("ts-node", "-D")]
    [InlineData("ts-node", "-O")]
    [InlineData("groovy", "--classpath")]
    [InlineData("groovy", "--disableopt")]
    [InlineData("groovy", "--basescript")]
    [InlineData("groovy", "-b")]
    [InlineData("raku", "--encoding")]
    [InlineData("tsx", "--include")]
    [InlineData("tsx", "--exclude")]
    [InlineData("tsx", "--ignore")]
    public void AValuedOption_TakesTheNextWord_SoTheCodeAfterItIsSeen(string program, string option)
    {
        Assert.NotNull(Validation.GetBlockedInvocation([program, option, "x", "-e", "code"]));
        Assert.Null(Validation.GetBlockedInvocation([program, option, "x", "script", "{{x}}"]));
    }

    // A placeholder in an option is judged after substitution.
    [Theory]
    [InlineData("luajit", "-{{o}}", "-e")]
    [InlineData("luajit", "-j{{o}}", "-jdump")]
    [InlineData("raku", "-M{{o}}", "-MTest; say 1")]
    [InlineData("groovy", "-D{{o}}", "-Dgroovy.starter.configscripts=x")]
    [InlineData("ts-node", "-r{{o}}", "-rdata:x,y")]
    public void APlaceholderInAnOption_IsJudgedOnceFilled(string program, string before, string after)
    {
        Assert.Null(Validation.GetBlockedInvocation([program, before, "script"]));
        Assert.NotNull(Validation.GetBlockedInvocation([program, after, "script"]));
    }

    [Theory]
    [InlineData("luajit", "-jflush", "-v", "s.lua", "{{x}}")]
    [InlineData("raku", "-cv", "s.raku", "{{x}}")]
    [InlineData("groovy", "-pr", "-d", "s.groovy", "{{x}}")]
    [InlineData("groovy", "C:/scripts/s.groovy", "{{x}}")]
    [InlineData("groovy", "s.groovy", "{{x}}", "@args", "a:b")]
    [InlineData("luajit", "s.lua", "{{x}}", "-e")]
    [InlineData("luajit", "-O3", "-joff", "-l", "mod", "s.lua", "{{x}}")]
    [InlineData("luajit", "-j", "on", "-E", "s.lua", "{{x}}")]
    [InlineData("raku", "s.raku", "{{x}}", "-e")]
    [InlineData("raku", "-Ilib", "-MJSON::Fast", "--ll-exception", "s.raku", "{{x}}")]
    [InlineData("groovy", "s.groovy", "{{x}}", "-e")]
    [InlineData("groovy", "-cp", "lib/a.jar:lib/b.jar", "-Dapp.mode=test", "-c", "UTF-8", "s.groovy", "{{x}}")]
    [InlineData("groovy", "--compile-static", "-pa", @"C:\my scripts\s.groovy", "{{x}}")]
    [InlineData("coffee", "s.coffee", "{{x}}", "-e")]
    [InlineData("coffee", "-r", "./lib/register", "-t", "s.coffee", "{{x}}")]
    [InlineData("ts-node", "s.ts", "{{x}}", "-e")]
    [InlineData("ts-node", "-T", "-r", "tsconfig-paths/register", "--project", "tsconfig.dev.json", "s.ts", "{{x}}")]
    [InlineData("ts-node", "--esm", "--swc", "-O", "{\"module\":\"esnext\"}", "s.ts", "{{x}}")]
    [InlineData("ts-node-esm", "s.ts", "{{x}}")]
    [InlineData("npx", "ts-node", "s.ts", "{{x}}")]
    [InlineData("tsx", "s.ts", "{{x}}", "-e")]
    [InlineData("tsx", "--tsconfig", "tsconfig.dev.json", "--no-cache", "--env-file=.env", "s.ts", "{{x}}")]
    [InlineData("tsx", "--no-warnings", "s.ts", "{{x}}")]
    [InlineData("tsx", "watch", "--clear-screen=false", "--include", "./data", "s.ts", "{{x}}")]
    public void AScript_IsAllowed(params string[] command) =>
        Assert.True(Validation.GetBlockedInvocation(command) is null, Validation.GetBlockedInvocation(command)?.Reason);

    [Theory]
    [InlineData("tsx", "s.ts", "{{@f}}")]
    [InlineData("irb", "s.rb", "{{@f}}")]
    [InlineData("raku", "s.raku", "{{@f}}")]
    [InlineData("rakudo", "s.raku", "{{@f}}")]
    [InlineData("perl6", "s.raku", "{{@f}}")]
    [InlineData("groovy", "s.groovy", "{{@f}}")]
    [InlineData("ts-node", "s.ts", "{{@f}}")]
    [InlineData("ts-node-script", "s.ts", "{{@f}}")]
    [InlineData("ts-script", "s.ts", "{{@f}}")]
    [InlineData("ts-node-cwd", "s.ts", "{{@f}}")]
    [InlineData("ts-node-esm", "s.ts", "{{@f}}")]
    [InlineData("ts-node-transpile-only", "s.ts", "{{@f}}")]
    [InlineData("docker", "run", "img", "luajit", "s.lua", "{{@f}}")]
    [InlineData("coffee", "s.coffee", "{{@f}}")]
    [InlineData("nice", "coffee", "s.coffee", "{{@f}}")]
    public void AFileToken_IsRefusedWithThem(params string[] command) =>
        Assert.NotNull(Validation.GetFileTokenRefusal(command));

    [Fact]
    public void Coffee_AsAnArgument_TakesAFileToken() =>
        Assert.Null(Validation.GetFileTokenRefusal(["helm", "upgrade", "coffee", "./chart", "-f", "{{@values.yaml}}"]));
}
