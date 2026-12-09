#if DEBUG
using System.Runtime.CompilerServices;
using TswapCli;

namespace TswapTests;

/// <summary>
/// Brief B3d (#171), D2: set when the test assembly loads, so the default ptrace_scope reader throws in every in-process
/// test, inside a seam scope or not: no test reads the real /proc/sys/kernel/yama/ptrace_scope. Debug builds only, as the
/// field is.
/// </summary>
internal static class TestAssemblyGuards
{
#pragma warning disable CA2255 // a test assembly's own guard: it must run before any test touches the seam
    [ModuleInitializer]
    internal static void ForbidRealYamaRead() => AttachRuleChecks.RealYamaReadForbidden = true;
#pragma warning restore CA2255
}
#endif
