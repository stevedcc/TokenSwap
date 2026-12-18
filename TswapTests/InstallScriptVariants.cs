using TswapCore;

namespace TswapTests;

/// <summary>
/// The inputs that change an install script's text, for <see cref="InstallScriptGoldenTests"/>: one named script per
/// variant. The generators branch on four things: how the binary's path is quoted (<c>BashWord</c>: double quotes,
/// or single quotes when the path holds one of <c>" $ ` \ !</c> or a control character), whether a broker SELinux
/// module is embedded (Linux), whether a Secure Enclave library is embedded (macOS) and whether tswap is already
/// installed (macOS). Every path below is generated without and with the embedded file.
/// </summary>
internal static class InstallScriptVariants
{
    /// <summary>Binary paths: each quoting branch, each character that selects it, and the placeholder names.</summary>
    private static readonly (string Name, string Path)[] Paths =
    [
        ("plain", "/opt/tswap/tswap"),
        ("empty", ""),
        ("space", "/home/a user/tswap download/tswap"),
        ("non-ascii", "/home/Bj\u00f6rn/t\u00e4st \u2713/tswap"),
        // A single quote alone keeps the double-quoted form.
        ("single-quote", "/home/o'brien/tswap"),
        ("double-quote", "/tmp/a\"b/tswap"),
        ("dollar", "/tmp/$HOME/tswap"),
        ("backtick", "/tmp/`id`/tswap"),
        ("backslash", "/tmp/a\\b/tswap"),
        ("bang", "/tmp/a!b/tswap"),
        ("newline", "/tmp/a\nb/tswap"),
        ("tab", "/tmp/a\tb/tswap"),
        ("delete", "/tmp/a\u007fb/tswap"),
        ("c1-control", "/tmp/a\u0085b/tswap"),
        // The single-quoted form, with single quotes to write as '\''.
        ("single-quotes-and-dollar", "/tmp/it's $(id)'s/'tswap'"),
        // The templates are filled with string.Replace in a fixed order, so a path that holds a placeholder's name
        // meets the later replacements. Pinned so that the order can't change unnoticed.
        ("names-binary-placeholder", "/tmp/TSWAP_BINARY_PATH_PLACEHOLDER/tswap"),
        ("names-broker-placeholder", "/tmp/TSWAP_BROKER_STEP_PLACEHOLDER/tswap"),
        ("names-running-placeholder", "/tmp/TSWAP_RUNNING_PLACEHOLDER/tswap"),
        ("names-macos-steps-placeholder", "/tmp/TSWAP_MACOS_BINARY_STEPS_PLACEHOLDER/tswap"),
        ("names-dylib-placeholder", "/tmp/TSWAP_SE_DYLIB_INSTALL_STEP_PLACEHOLDER/tswap"),
    ];

    private const string Module = "(block tswap_broker\n    (type t)\n)\n";

    private static readonly byte[] Dylib = [0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01];

    private static byte[] EveryByte() => [.. Enumerable.Range(0, 256).Select(i => (byte)i)];

    private static string PathNamed(string name) => Paths.Single(p => p.Name == name).Path;

    public static IReadOnlyList<(string Name, string Script)> All()
    {
        var all = new List<(string Name, string Script)>
        {
            ("powershell", InstallScript.GetPowerShellScript()),
        };

        foreach (var (name, path) in Paths)
        {
            all.Add(($"linux/{name}/no-module", InstallScript.GetBashScript(path)));
            all.Add(($"linux/{name}/module", InstallScript.GetBashScript(path, Module)));
            all.Add(($"macos/{name}/no-dylib", InstallScript.GetMacOSScript(path)));
            all.Add(($"macos/{name}/dylib", InstallScript.GetMacOSScript(path, Dylib)));
        }

        var plain = PathNamed("plain");
        all.Add(("linux/plain/explicit-null-module", InstallScript.GetBashScript(plain, null)));
        all.Add(("linux/plain/empty-module", InstallScript.GetBashScript(plain, "")));
        all.Add(("linux/plain/non-ascii-module", InstallScript.GetBashScript(plain, "; r\u00e8gle \u2713\r\n(block b)")));
        all.Add(("linux/plain/long-module", InstallScript.GetBashScript(plain, string.Concat(Enumerable.Repeat(Module, 200)))));

        all.Add(("macos/plain/explicit-not-installed", InstallScript.GetMacOSScript(plain, Dylib, binaryInstalled: false)));
        all.Add(("macos/plain/empty-dylib", InstallScript.GetMacOSScript(plain, [])));
        all.Add(("macos/plain/one-byte-dylib", InstallScript.GetMacOSScript(plain, [0])));
        all.Add(("macos/plain/every-byte-dylib", InstallScript.GetMacOSScript(plain, EveryByte())));

        // Already installed: the per-user script, which holds neither the path nor the library.
        all.Add(("macos-installed/plain/no-dylib", InstallScript.GetMacOSScript(plain, null, binaryInstalled: true)));
        all.Add(("macos-installed/plain/dylib", InstallScript.GetMacOSScript(plain, Dylib, binaryInstalled: true)));
        all.Add(("macos-installed/single-quotes-and-dollar/dylib", InstallScript.GetMacOSScript(PathNamed("single-quotes-and-dollar"), EveryByte(), binaryInstalled: true)));
        all.Add(("macos-installed/names-running-placeholder/dylib", InstallScript.GetMacOSScript(PathNamed("names-running-placeholder"), Dylib, binaryInstalled: true)));

        return all;
    }
}
