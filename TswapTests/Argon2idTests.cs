using System.Diagnostics;
using System.Security.Cryptography;
using TswapCore;
using Xunit;

namespace TswapTests;

public class Argon2idTests
{
    [Fact]
    [Trait("Category", "Perf")] // wall clock: run on purpose with ./runtests.sh --perf (#300)
    public void Argon2id_CompletesWithinBudget()
    {
        var salt = RandomNumberGenerator.GetBytes(32);

        var stopwatch = Stopwatch.StartNew();
        var derived = ExportCrypto.DeriveArgon2id("correct-horse-battery-staple", salt, ExportCrypto.DefaultArgon2idParams);
        stopwatch.Stop();

        Assert.Equal(32, derived.Length);

        // The doc comment on ExportCrypto's Argon2id constants claims this is "well under a
        // second on ordinary current hardware." Budget generously (well beyond that claim) to
        // leave headroom for slower/loaded CI runners without making this flaky, while still
        // catching a regression if someone bumps the parameters to something absurdly slow.
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(3),
            $"Argon2id derivation took {stopwatch.Elapsed.TotalSeconds:F2}s, expected under 3s");
    }

    [Fact]
    public void DefaultParams_AreArgon2id_19MiB_TwoPasses_OneLane()
    {
        // Pins the export KDF in every run; its time budget (above) runs only in --perf.
        Assert.Equal(new KdfParams(KdfAlgorithm.Argon2id, MemoryKiB: 19 * 1024, TimeCost: 2, Parallelism: 1), ExportCrypto.DefaultArgon2idParams);
    }

    [Fact]
    public void Argon2id_Deterministic()
    {
        var salt = RandomNumberGenerator.GetBytes(32);

        var k1 = ExportCrypto.DeriveArgon2id("correct-horse-battery-staple", salt, ExportCrypto.DefaultArgon2idParams);
        var k2 = ExportCrypto.DeriveArgon2id("correct-horse-battery-staple", salt, ExportCrypto.DefaultArgon2idParams);

        Assert.Equal(k1, k2);
    }

    // --- The bounds on parameters read from an export file ---

    /// <summary>A parameter outside the bounds is refused before Argon2id runs: the largest values here would not finish.</summary>
    /// <summary>The refusal says what to do next (review of the crypto hardening, item 8).</summary>
    private const string NextStep =
        "The file is damaged or was not written by tswap, and nothing was imported: export the vault again and import that file.";

    [Theory]
    [InlineData(int.MaxValue, 2, 1, "memory cost 2147483647 KiB (accepted 19456 to 262144)")]
    [InlineData(262145, 2, 1, "memory cost 262145 KiB (accepted 19456 to 262144)")]
    [InlineData(19455, 2, 1, "memory cost 19455 KiB (accepted 19456 to 262144)")]
    [InlineData(0, 2, 1, "memory cost 0 KiB (accepted 19456 to 262144)")]
    [InlineData(-1, 2, 1, "memory cost -1 KiB (accepted 19456 to 262144)")]
    [InlineData(19456, int.MaxValue, 1, "time cost 2147483647 (accepted 1 to 8)")]
    [InlineData(19456, 9, 1, "time cost 9 (accepted 1 to 8)")]
    [InlineData(19456, 0, 1, "time cost 0 (accepted 1 to 8)")]
    [InlineData(19456, -1, 1, "time cost -1 (accepted 1 to 8)")]
    [InlineData(19456, 2, int.MaxValue, "parallelism 2147483647 (accepted 1 to 4)")]
    [InlineData(19456, 2, 5, "parallelism 5 (accepted 1 to 4)")]
    [InlineData(19456, 2, 0, "parallelism 0 (accepted 1 to 4)")]
    [InlineData(19456, 2, -1, "parallelism -1 (accepted 1 to 4)")]
    public void DeriveArgon2id_ParameterOutOfBounds_RefusedBeforeDeriving(int memoryKiB, int timeCost, int parallelism, string expected)
    {
        var kdf = new KdfParams(KdfAlgorithm.Argon2id, MemoryKiB: memoryKiB, TimeCost: timeCost, Parallelism: parallelism);

        var ex = Assert.Throws<TswapException>(() => ExportCrypto.DeriveArgon2id("correct-horse-battery-staple", new byte[32], kdf));

        Assert.Equal($"Export file's Argon2id parameters are out of bounds: {expected}. {NextStep}", ex.Message);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(65)]
    public void DeriveArgon2id_SaltLengthOutOfBounds_Refused(int saltLength)
    {
        var ex = Assert.Throws<TswapException>(() =>
            ExportCrypto.DeriveArgon2id("correct-horse-battery-staple", new byte[saltLength], ExportCrypto.DefaultArgon2idParams));

        Assert.Equal($"Export file's salt is {saltLength} bytes (accepted 16 to 64). {NextStep}", ex.Message);
    }

    /// <summary>Every export tswap has written carries the default parameters and a 32-byte salt; the bounds admit both edges too.</summary>
    [Fact]
    public void DeriveArgon2id_DefaultsAndBoundaries_StillDerive()
    {
        Assert.Equal(32, ExportCrypto.DeriveArgon2id("p", new byte[32], ExportCrypto.DefaultArgon2idParams).Length);
        Assert.Equal(32, ExportCrypto.DeriveArgon2id("p", new byte[16], new KdfParams(KdfAlgorithm.Argon2id, MemoryKiB: 19456, TimeCost: 1, Parallelism: 4)).Length);
        Assert.Equal(32, ExportCrypto.DeriveArgon2id("p", new byte[64], ExportCrypto.DefaultArgon2idParams).Length);
    }
}
