using Xunit;

namespace TswapTests;

/// <summary>The platforms the suite runs on (CI's three legs).</summary>
public enum TestPlatform
{
    Linux,
    MacOS,
    Windows,
}

/// <summary>Where a platform-only test runs.</summary>
public enum PlatformRequirement
{
    /// <summary>Linux and macOS (skipped on Windows).</summary>
    Unix,
    /// <summary>Linux only.</summary>
    Linux,
    /// <summary>macOS only.</summary>
    MacOS,
    /// <summary>Windows only.</summary>
    Windows,
    /// <summary>Windows and macOS (skipped on Linux).</summary>
    NotLinux,
}

/// <summary>
/// The one decision behind the platform attributes (#181): a platform-only test reports Skipped elsewhere, with a
/// reason, instead of returning early and reporting Passed while asserting nothing.
/// </summary>
internal static class PlatformFacts
{
    /// <summary>The platform this process runs on.</summary>
    public static TestPlatform Current =>
        OperatingSystem.IsWindows() ? TestPlatform.Windows
        : OperatingSystem.IsMacOS() ? TestPlatform.MacOS
        : TestPlatform.Linux;

    /// <summary>
    /// Null when a test that needs <paramref name="requirement"/> runs on <paramref name="platform"/>; otherwise the
    /// skip reason, which names where it runs and, when given, <paramref name="why"/>.
    /// </summary>
    public static string? SkipReason(PlatformRequirement requirement, TestPlatform platform, string? why = null)
    {
        var (runs, where) = requirement switch
        {
            PlatformRequirement.Unix => (platform is not TestPlatform.Windows, "Linux and macOS"),
            PlatformRequirement.Linux => (platform is TestPlatform.Linux, "Linux"),
            PlatformRequirement.MacOS => (platform is TestPlatform.MacOS, "macOS"),
            PlatformRequirement.Windows => (platform is TestPlatform.Windows, "Windows"),
            PlatformRequirement.NotLinux => (platform is not TestPlatform.Linux, "Windows and macOS"),
            _ => throw new ArgumentOutOfRangeException(nameof(requirement), requirement, null),
        };
        if (runs)
            return null;
        return string.IsNullOrWhiteSpace(why) ? $"Runs on {where} only." : $"Runs on {where} only: {why}";
    }

    public static string? SkipHere(PlatformRequirement requirement, string? why) => SkipReason(requirement, Current, why);

    /// <summary>The default why of <see cref="NonRootFactAttribute"/> and <see cref="NonRootTheoryAttribute"/>.</summary>
    public const string SudoRefusalWhy = "RequireSudo lets a privileged process through, so its refusal can't be seen";

    /// <summary>The default why of <see cref="UnixNonRootFactAttribute"/>.</summary>
    public const string FileModesWhy = "file permissions don't bind root";

    /// <summary>
    /// Null when the process isn't <paramref name="privileged"/>; otherwise the skip reason, which names who runs the
    /// test on <paramref name="platform"/> (a non-root user; on Windows, a process that isn't elevated) and
    /// <paramref name="why"/>.
    /// </summary>
    public static string? NonRootSkipReason(bool privileged, TestPlatform platform, string why) =>
        !privileged ? null
        : platform is TestPlatform.Windows ? $"Runs in a non-elevated process only: {why}"
        : $"Runs as a non-root user only: {why}";

    public static string? NonRootSkipHere(string why) => NonRootSkipReason(Environment.IsPrivilegedProcess, Current, why);

    /// <summary>
    /// Null where ConPTY exists (Windows 10 1809, build 17763, or later); otherwise the skip reason, naming
    /// <paramref name="windowsVersion"/>.
    /// </summary>
    public static string? ConPtySkipReason(Version windowsVersion) =>
        windowsVersion >= new Version(10, 0, 17763)
            ? null
            : $"Needs ConPTY (Windows 10 1809, build 17763, or later); this Windows is {windowsVersion}.";
}

/// <summary>A fact that runs on Linux and macOS and is skipped on Windows.</summary>
public sealed class UnixFactAttribute : FactAttribute
{
    public UnixFactAttribute(string? why = null) => Skip = PlatformFacts.SkipHere(PlatformRequirement.Unix, why);
}

/// <summary>
/// #474 review M-1: a fact that runs on Linux and macOS as a non-root user. Skipped, with a reason, on Windows and under
/// root (whose file permissions don't bind), instead of returning early and reporting Passed (#181).
/// </summary>
public sealed class UnixNonRootFactAttribute : FactAttribute
{
    public UnixNonRootFactAttribute(string? why = null) =>
        Skip = PlatformFacts.SkipHere(PlatformRequirement.Unix, why) ?? PlatformFacts.NonRootSkipHere(why ?? PlatformFacts.FileModesWhy);
}

/// <summary>
/// Survey finding 18: a fact that runs in an unprivileged process on every platform. Skipped, with a reason, under root
/// and in an elevated Windows process (Windows CI), instead of returning early and reporting Passed (#181). The default
/// why is the sudo refusal, which a privileged process never gets.
/// </summary>
public sealed class NonRootFactAttribute : FactAttribute
{
    public NonRootFactAttribute(string? why = null) => Skip = PlatformFacts.NonRootSkipHere(why ?? PlatformFacts.SudoRefusalWhy);
}

/// <summary>Survey finding 18: the theory form of <see cref="NonRootFactAttribute"/>.</summary>
public sealed class NonRootTheoryAttribute : TheoryAttribute
{
    public NonRootTheoryAttribute(string? why = null) => Skip = PlatformFacts.NonRootSkipHere(why ?? PlatformFacts.SudoRefusalWhy);
}

/// <summary>
/// Survey finding 18: a fact that runs on Linux as a non-root user. Skipped, with a reason, elsewhere and under root.
/// The why covers both conditions, since either reason quotes it.
/// </summary>
public sealed class LinuxNonRootFactAttribute : FactAttribute
{
    public LinuxNonRootFactAttribute(string why) =>
        Skip = PlatformFacts.SkipHere(PlatformRequirement.Linux, why) ?? PlatformFacts.NonRootSkipHere(why);
}

/// <summary>A theory that runs on Linux and macOS and is skipped on Windows.</summary>
public sealed class UnixTheoryAttribute : TheoryAttribute
{
    public UnixTheoryAttribute(string? why = null) => Skip = PlatformFacts.SkipHere(PlatformRequirement.Unix, why);
}

/// <summary>A fact that runs on Linux only.</summary>
public sealed class LinuxFactAttribute : FactAttribute
{
    public LinuxFactAttribute(string? why = null) => Skip = PlatformFacts.SkipHere(PlatformRequirement.Linux, why);
}

/// <summary>A theory that runs on Linux only.</summary>
public sealed class LinuxTheoryAttribute : TheoryAttribute
{
    public LinuxTheoryAttribute(string? why = null) => Skip = PlatformFacts.SkipHere(PlatformRequirement.Linux, why);
}

/// <summary>A fact that runs on macOS only.</summary>
public sealed class MacFactAttribute : FactAttribute
{
    public MacFactAttribute(string? why = null) => Skip = PlatformFacts.SkipHere(PlatformRequirement.MacOS, why);
}

/// <summary>A fact that runs on Windows only.</summary>
public sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute(string? why = null) => Skip = PlatformFacts.SkipHere(PlatformRequirement.Windows, why);
}

/// <summary>A theory that runs on Windows only.</summary>
public sealed class WindowsTheoryAttribute : TheoryAttribute
{
    public WindowsTheoryAttribute(string? why = null) => Skip = PlatformFacts.SkipHere(PlatformRequirement.Windows, why);
}

/// <summary>A fact that runs on Windows and macOS and is skipped on Linux.</summary>
public sealed class NotLinuxFactAttribute : FactAttribute
{
    public NotLinuxFactAttribute(string? why = null) => Skip = PlatformFacts.SkipHere(PlatformRequirement.NotLinux, why);
}

/// <summary>
/// A fact that needs ConPTY: runs on Windows 10 1809 (build 17763) or later, and is skipped with a reason off Windows and
/// on older Windows (#362), instead of returning early and reporting Passed.
/// </summary>
public sealed class WindowsConPtyFactAttribute : FactAttribute
{
    // The second part is reached only on Windows, where .NET reports the real version.
    public WindowsConPtyFactAttribute(string? why = null) =>
        Skip = PlatformFacts.SkipHere(PlatformRequirement.Windows, why) ?? PlatformFacts.ConPtySkipReason(Environment.OSVersion.Version);
}

/// <summary>
/// Brief T62 (GLM M5): a fact that needs a Unicode library (ICU). Under .NET's invariant mode
/// (<c>DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1</c>) normalisation is a no-op, so no NFC or NFD fingerprint entries are
/// computed and a test about them can't tell its outcome from its break; it is skipped there with this reason.
/// </summary>
public sealed class IcuFactAttribute : FactAttribute
{
    public const string SkipReason =
        "Needs ICU: under .NET's invariant mode (DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1) normalisation is a no-op, so " +
        "no NFC or NFD fingerprint entries are computed and a base-only set equals the recomputed one.";

    public IcuFactAttribute() => Skip = HasIcu ? null : SkipReason;

    /// <summary>Whether this process normalises Unicode (false in invariant mode).</summary>
    public static bool HasIcu => "Jos\u00e9".Normalize(System.Text.NormalizationForm.FormD).Length == 5;
}

/// <summary>
/// A measurement that runs only on request: with <c>TSWAP_PERF=1</c> it runs, otherwise it is skipped with a reason,
/// instead of returning early and reporting Passed (#181). It sets no trait: the class or method still carries
/// <c>[Trait("Category", "Perf")]</c>, which keeps it out of every default and CI run.
/// </summary>
public sealed class OptInPerfFactAttribute : FactAttribute
{
    public const string SkipReason = "Not measured: set TSWAP_PERF=1 (Release-like build) to run the throughput measurement.";

    public OptInPerfFactAttribute() => Skip = Environment.GetEnvironmentVariable("TSWAP_PERF") == "1" ? null : SkipReason;
}

/// <summary>
/// Brief T71 (#492): a fact that needs dash, Debian's and Ubuntu's <c>/bin/sh</c>. On Linux it runs when <c>dash</c> is on
/// <c>PATH</c>, or when <c>CI_REQUIRE_DASH=1</c> (the Linux CI legs), where it is never skipped; otherwise it is skipped
/// with a reason. An attribute can only skip, so each test starts with <see cref="RequireDash"/>, which fails under
/// <c>CI_REQUIRE_DASH=1</c> when dash is missing (the <c>SandboxBed.CanRun</c> shape).
/// </summary>
public sealed class DashFactAttribute : FactAttribute
{
    public const string NotInstalledReason = "Needs dash (Debian's and Ubuntu's /bin/sh), which isn't installed here.";

    public DashFactAttribute() =>
        Skip = PlatformFacts.SkipHere(PlatformRequirement.Linux, "dash is Debian's and Ubuntu's /bin/sh")
               ?? (Required || DashPath is not null ? null : NotInstalledReason);

    private static bool Required => Environment.GetEnvironmentVariable("CI_REQUIRE_DASH") == "1";

    /// <summary>dash's full path from <c>PATH</c>, or null.</summary>
    public static string? DashPath =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(dir => Path.Combine(dir, "dash"))
            .FirstOrDefault(File.Exists);

    /// <summary>dash's full path; fails the test when it isn't on <c>PATH</c> (reached only under <c>CI_REQUIRE_DASH=1</c>).</summary>
    public static string RequireDash()
    {
        var dash = DashPath;
        if (dash is null)
            Assert.Fail("CI_REQUIRE_DASH=1 but dash is not on PATH");
        return dash;
    }
}

/// <summary>
/// Brief T74 (E6): a fact that makes symbolic links. Skipped only on Windows, and only when
/// <see cref="File.CreateSymbolicLink"/> throws <see cref="IOException"/> or <see cref="UnauthorizedAccessException"/>
/// there (an account without Developer Mode or the privilege); the skip reason says so.
/// </summary>
public sealed class SymlinkFactAttribute : FactAttribute
{
    public SymlinkFactAttribute() => Skip = SymlinkProbe.SkipReason.Value;
}

/// <summary>Brief T74: the theory form of <see cref="SymlinkFactAttribute"/>.</summary>
public sealed class SymlinkTheoryAttribute : TheoryAttribute
{
    public SymlinkTheoryAttribute() => Skip = SymlinkProbe.SkipReason.Value;
}

internal static class SymlinkProbe
{
    public static readonly Lazy<string?> SkipReason = new(() =>
    {
        if (!OperatingSystem.IsWindows())
            return null;
        var dir = Directory.CreateTempSubdirectory("tswap-link-probe-").FullName;
        try
        {
            var target = Path.Combine(dir, "target");
            File.WriteAllText(target, "");
            File.CreateSymbolicLink(Path.Combine(dir, "link"), target);
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return $"File.CreateSymbolicLink threw {ex.GetType().Name} on this Windows account (no Developer Mode or symlink privilege).";
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    });
}
