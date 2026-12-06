using TswapCore;

namespace TswapCli.Commands;

/// <summary>
/// Brief T74 D8 test seams (null outside tests): <see cref="BeforeApproveDelete"/> runs before each approve file
/// <c>slot accept</c> or <c>slot request</c> deletes (it may throw, or delete the file itself); <see cref="Sweep"/> is the
/// legacy-key sweep's; <see cref="AfterSecretReleased"/> sees each secret a request or accept is done with
/// (<c>"kek-slot"</c>, <c>"pending-private-key"</c>, <c>"vault-key"</c>) after it was zeroed.
/// </summary>
public sealed class AcceptFileSeams
{
    public Action<string>? BeforeApproveDelete { get; init; }
    public LegacyKeySweepSeams? Sweep { get; init; }
    public Action<string, byte[]>? AfterSecretReleased { get; init; }
}
