using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using TswapCore;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T74 task 1, table X: a version 3 approve file binds its <c>CreatedAt</c> and <c>ValidForSeconds</c> into the
/// K_v wrap's AAD (D3). A wrap without the suffix keeps today's AAD: the existing <see cref="RecoverySlotWrapTests"/>
/// round trips pass unchanged.
/// </summary>
public class SlotEnrolmentAadTests
{
    private const byte FormatVersion = KeyringFormat.KeyringFormatVersion;
    private const byte K = 1;
    private static readonly byte[] VaultId = RandomNumberGenerator.GetBytes(KeyringFormat.VaultIdSize);
    private static readonly byte[] SlotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
    private static readonly EnrolmentTimes Times = new(1_796_378_400, 604_800);

    [Fact]
    public void AadSuffix_IsTheLabelThenBothValuesBigEndian()
    {
        var suffix = EnrolmentValidity.AadSuffix(Times);

        Assert.Equal(41, suffix.Length);
        Assert.Equal("tswap/approve-validity/v1", Encoding.ASCII.GetString(suffix, 0, 25));
        Assert.Equal(1_796_378_400, BinaryPrimitives.ReadInt64BigEndian(suffix.AsSpan(25, 8)));
        Assert.Equal(604_800, BinaryPrimitives.ReadInt64BigEndian(suffix.AsSpan(33, 8)));
        Assert.Equal(Convert.FromHexString("000000006B128F20" + "0000000000093A80"), suffix[25..]);
    }

    public static TheoryData<string> WrongSuffixes => ["none", "CreatedAt + 1", "ValidForSeconds + 1", "CreatedAt - 1"];

    [Theory]
    [MemberData(nameof(WrongSuffixes))]
    public void AWrapWithTheSuffix_DoesNotUnwrapWithAnotherSuffix(string which)
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recipient = SlotKeyPair.Generate();
        var (ephemeral, wrapped) = RecoverySlotWrap.Wrap(vaultKey, recipient.PublicKey, FormatVersion, VaultId, K, SlotId,
            aadSuffix: EnrolmentValidity.AadSuffix(Times));
        var other = which switch
        {
            "none" => null,
            "CreatedAt + 1" => EnrolmentValidity.AadSuffix(Times with { CreatedAt = Times.CreatedAt + 1 }),
            "CreatedAt - 1" => EnrolmentValidity.AadSuffix(Times with { CreatedAt = Times.CreatedAt - 1 }),
            _ => EnrolmentValidity.AadSuffix(Times with { ValidForSeconds = Times.ValidForSeconds + 1 }),
        };

        var ex = Assert.Throws<TswapException>(() => RecoverySlotWrap.Unwrap(
            wrapped, ephemeral, recipient.PrivateKey, FormatVersion, VaultId, K, SlotId, aadSuffix: other));
        Assert.Equal(SlotPayloadWrap.AuthenticationFailedMessage, ex.Message);
    }

    [Fact]
    public void AWrapWithTheSuffix_UnwrapsWithTheSameSuffix()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recipient = SlotKeyPair.Generate();
        var (ephemeral, wrapped) = RecoverySlotWrap.Wrap(vaultKey, recipient.PublicKey, FormatVersion, VaultId, K, SlotId,
            aadSuffix: EnrolmentValidity.AadSuffix(Times));

        var unwrapped = RecoverySlotWrap.Unwrap(wrapped, ephemeral, recipient.PrivateKey, FormatVersion, VaultId, K, SlotId,
            aadSuffix: EnrolmentValidity.AadSuffix(Times));

        Assert.True(unwrapped.AsSpan().SequenceEqual(vaultKey), "the unwrapped K_v differs from the wrapped one");
    }

    [Fact]
    public void AWrapWithoutASuffix_DoesNotUnwrapWithOne()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recipient = SlotKeyPair.Generate();
        var (ephemeral, wrapped) = RecoverySlotWrap.Wrap(vaultKey, recipient.PublicKey, FormatVersion, VaultId, K, SlotId);

        Assert.Throws<TswapException>(() => RecoverySlotWrap.Unwrap(
            wrapped, ephemeral, recipient.PrivateKey, FormatVersion, VaultId, K, SlotId, aadSuffix: EnrolmentValidity.AadSuffix(Times)));
    }
}
