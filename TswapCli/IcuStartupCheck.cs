using System.Runtime.InteropServices;

namespace TswapCli;

/// <summary>
/// #463: on Linux .NET needs ICU (libicu) and aborts with its own trace when no copy loads. Program.cs asks this first,
/// before anything makes .NET load ICU, and stops with <see cref="MissingText"/> instead.
/// </summary>
internal static partial class IcuStartupCheck
{
    /// <summary>Exit code when ICU is missing (tswap's usual error code).</summary>
    public const int ExitCode = 1;

    /// <summary>What tswap says when ICU is missing (ASCII only, so any terminal encoding shows it).</summary>
    public const string MissingText =
        "tswap can't start: it needs ICU (libicu, the Unicode library .NET uses), and no usable copy is installed here.\n" +
        "Install it with your package manager, then run tswap again:\n" +
        "  Debian, Ubuntu:  sudo apt install libicuNN   ('apt search ^libicu[0-9]' shows NN: 72 on Debian 12, 74 on Ubuntu 24.04)\n" +
        "  Fedora, RHEL:    sudo dnf install libicu\n" +
        "  Alpine:          apk add icu-libs\n" +
        "See https://github.com/stevedcc/TokenSwap/blob/main/docs/install.md#prerequisites";

    /// <summary><see cref="MissingText"/> and a line feed, as bytes: written to stderr with no encoder at all.</summary>
    public static ReadOnlySpan<byte> MissingTextUtf8 =>
        "tswap can't start: it needs ICU (libicu, the Unicode library .NET uses), and no usable copy is installed here.\n"u8 +
        "Install it with your package manager, then run tswap again:\n"u8 +
        "  Debian, Ubuntu:  sudo apt install libicuNN   ('apt search ^libicu[0-9]' shows NN: 72 on Debian 12, 74 on Ubuntu 24.04)\n"u8 +
        "  Fedora, RHEL:    sudo dnf install libicu\n"u8 +
        "  Alpine:          apk add icu-libs\n"u8 +
        "See https://github.com/stevedcc/TokenSwap/blob/main/docs/install.md#prerequisites\n"u8;

    /// <summary>True when tswap must stop: Linux, the runtime is not told to run without ICU, and ICU can't be loaded.</summary>
    /// <remarks>
    /// The variables are compared ordinally, never parsed: parsing ignoring case would itself make .NET load ICU. The
    /// runtime's invariant mode takes "1" or any casing of "true"; only exactly "1" and "true" skip the check (tswap then
    /// refuses with <see cref="InvariantText"/>), so another
    /// casing with no ICU is refused where the runtime would have run invariant (fail closed). An empty
    /// <c>DOTNET_SYSTEM_GLOBALIZATION_APPLOCALICU</c> is unset to the runtime too (it then probes the system ICU), so it
    /// runs the check; a non-empty one names an app-local ICU this check can't see, whose absence the runtime reports
    /// itself. The AppContext switches (<c>System.Globalization.Invariant</c>, <c>System.Globalization.AppLocalIcu</c>,
    /// <c>&lt;InvariantGlobalization&gt;</c>) are not read: TswapCli.csproj sets neither, so only a custom build is
    /// affected, and it fails closed (tswap asks for ICU where the runtime would have run without it).
    /// </remarks>
    public static bool ShouldRefuse(bool isLinux, Func<string, string?> env, Func<bool> loadIcu) =>
        isLinux
        && env("DOTNET_SYSTEM_GLOBALIZATION_INVARIANT") is not ("1" or "true")
        && env("DOTNET_SYSTEM_GLOBALIZATION_APPLOCALICU") is null or ""
        && !loadIcu();

    /// <summary>
    /// #495: what tswap says in the runtime's invariant mode (ASCII only). There <c>string.Normalize</c> returns its text
    /// unchanged and says nothing, so masking would miss a value the output spells in the other normal form.
    /// </summary>
    public const string InvariantText =
        "tswap can't run in .NET's globalisation-invariant mode: it switches Unicode normalisation off, so 'run' and 'redact'\n" +
        "could print a secret whose accented letters are spelled another way, and a vault password with one might not match.\n" +
        "The mode is usually switched on by DOTNET_SYSTEM_GLOBALIZATION_INVARIANT; run tswap without that variable\n" +
        "(on Linux, tswap then needs ICU, and says so if it is missing).\n" +
        "See https://github.com/stevedcc/TokenSwap/blob/main/docs/install.md#prerequisites";

    /// <summary><see cref="InvariantText"/> and a line feed, as bytes.</summary>
    public static ReadOnlySpan<byte> InvariantTextUtf8 =>
        "tswap can't run in .NET's globalisation-invariant mode: it switches Unicode normalisation off, so 'run' and 'redact'\n"u8 +
        "could print a secret whose accented letters are spelled another way, and a vault password with one might not match.\n"u8 +
        "The mode is usually switched on by DOTNET_SYSTEM_GLOBALIZATION_INVARIANT; run tswap without that variable\n"u8 +
        "(on Linux, tswap then needs ICU, and says so if it is missing).\n"u8 +
        "See https://github.com/stevedcc/TokenSwap/blob/main/docs/install.md#prerequisites\n"u8;

    /// <summary>
    /// #495: whether this process normalises Unicode text, tried in both directions. It asks the runtime, not the
    /// environment variable, so the mode is seen however it was switched on. Every OS; it loads ICU, so it comes after
    /// <see cref="ShouldRefuse"/>.
    /// </summary>
    public static bool Normalises() =>
        string.Equals("A\u030a".Normalize(System.Text.NormalizationForm.FormC), "\u00c5", StringComparison.Ordinal)
        && string.Equals("\u00c5".Normalize(System.Text.NormalizationForm.FormD), "A\u030a", StringComparison.Ordinal);

    /// <summary>The runtime's own ICU probe (pal_icushim.c): 1 when it loaded ICU, 0 when no ICU library opens. Once one
    /// opens, a missing symbol or data makes it abort, as the runtime's own start would.</summary>
    /// <remarks>Safe only because this P/Invoke is not resolved by name at run time: in NativeAOT the runtime's own
    /// libSystem.Globalization.Native is linked statically, and in a JIT build CoreCLR resolves the name natively. A
    /// P/Invoke resolved by the managed name search (as libc's is in NativeAOT) runs an ignore-case IndexOf, which reads
    /// GlobalizationMode.Invariant first (Ordinal.cs) and so aborts without ICU: the #463 trace. If an SDK update
    /// changes that, WithoutIcu_TswapSaysInstallLibicu on CI's AOT leg fails with the runtime's abort.</remarks>
    [LibraryImport("libSystem.Globalization.Native", EntryPoint = "GlobalizationNative_LoadICU")]
    private static partial int LoadIcuNative();

    public static bool LoadIcu() => LoadIcuNative() != 0;
}
