using System.Globalization;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T74 task 1, table W: the validity rule (<see cref="EnrolmentValidity.Check"/>), generated over anchors, offsets
/// and validities, against the inequality of D1 written out here on its own: valid when
/// <c>created − 10 min ≤ now &lt; expires</c>, from the future when <c>now &lt; created − 10 min</c>, expired otherwise.
/// </summary>
public class EnrolmentValidityTests
{
    private static readonly DateTimeOffset[] Anchors =
    [
        DateTimeOffset.Parse("2026-12-04T10:00:00Z", CultureInfo.InvariantCulture),
        DateTimeOffset.Parse("2028-02-29T23:59:59Z", CultureInfo.InvariantCulture),
        DateTimeOffset.Parse("2028-02-22T12:00:00Z", CultureInfo.InvariantCulture), // a 7-day window ends on 29 Feb
        DateTimeOffset.Parse("2026-12-28T00:00:00Z", CultureInfo.InvariantCulture), // a 7-day window crosses the year end
    ];

    private static readonly TimeSpan[] Offsets =
    [
        TimeSpan.FromDays(-1),
        TimeSpan.FromMinutes(-10) - TimeSpan.FromMilliseconds(1),
        TimeSpan.FromMinutes(-10),
        TimeSpan.Zero,
        TimeSpan.FromDays(7) - TimeSpan.FromMilliseconds(1),
        TimeSpan.FromDays(7),
        TimeSpan.FromDays(7) + TimeSpan.FromSeconds(1),
        TimeSpan.FromDays(40),
    ];

    private static EnrolmentValidityState Expected(DateTimeOffset created, long validForSeconds, DateTimeOffset now)
    {
        var expires = created.AddSeconds(validForSeconds);
        if (now < created.AddMinutes(-10))
            return EnrolmentValidityState.FromTheFuture;
        if (now < expires)
            return EnrolmentValidityState.Valid;
        return EnrolmentValidityState.Expired;
    }

    [Fact]
    public void Check_FollowsTheInequality_AtEveryAnchorOffsetAndValidity()
    {
        var hits = new Dictionary<EnrolmentValidityState, int>
        {
            [EnrolmentValidityState.Valid] = 0, [EnrolmentValidityState.Expired] = 0, [EnrolmentValidityState.FromTheFuture] = 0,
        };
        var skipped = 0;
        List<(EnrolmentTimes Times, DateTimeOffset Created)> cases = [];
        foreach (var anchor in Anchors)
            foreach (var validFor in new long[] { 604_800, 1 })
                cases.Add((new EnrolmentTimes(anchor.ToUnixTimeSeconds(), validFor), anchor));
        cases.Add((new EnrolmentTimes(EnrolmentValidity.MaxCreatedAt, EnrolmentValidity.MaxValidForSeconds),
            DateTimeOffset.FromUnixTimeSeconds(EnrolmentValidity.MaxCreatedAt)));

        foreach (var (times, created) in cases)
            foreach (var offset in Offsets)
            {
                if (DateTimeOffset.MaxValue - created < offset)
                {
                    skipped++;
                    continue;
                }
                var now = created + offset;
                var expected = Expected(created, times.ValidForSeconds, now);
                var actual = EnrolmentValidity.Check(times, now);
                Assert.True(expected == actual, $"created {created:O}, valid for {times.ValidForSeconds} s, now {now:O}: expected {expected}, got {actual}");
                hits[actual]++;
            }

        Assert.All(hits, h => Assert.True(h.Value >= 8, $"{h.Key} was hit {h.Value} times, fewer than 8"));
        Assert.Equal(1, skipped); // only the top anchor's +40 days passes DateTimeOffset.MaxValue
    }

    [Fact]
    public void Expires_TheLeapDayAnchor_IsSevenDaysLater()
    {
        var times = new EnrolmentTimes(DateTimeOffset.Parse("2028-02-29T23:59:59Z", CultureInfo.InvariantCulture).ToUnixTimeSeconds(), 604_800);

        Assert.Equal(DateTimeOffset.Parse("2028-03-07T23:59:59Z", CultureInfo.InvariantCulture), times.Expires);
    }

    [Fact]
    public void Expires_AWindowEndingOnTheLeapDay()
    {
        var times = new EnrolmentTimes(DateTimeOffset.Parse("2028-02-22T12:00:00Z", CultureInfo.InvariantCulture).ToUnixTimeSeconds(), 604_800);

        Assert.Equal(DateTimeOffset.Parse("2028-02-29T12:00:00Z", CultureInfo.InvariantCulture), times.Expires);
    }

    [Fact]
    public void Check_AtTheLastInstant_DoesNotThrow()
    {
        var times = new EnrolmentTimes(EnrolmentValidity.MaxCreatedAt, EnrolmentValidity.MaxValidForSeconds);

        Assert.Equal(EnrolmentValidityState.Expired, EnrolmentValidity.Check(times, DateTimeOffset.MaxValue));
    }

    [Theory]
    [InlineData("de-DE")]
    [InlineData("ar-SA")]
    public void Format_IsTheSameInEveryCulture(string culture)
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo(culture);

            Assert.Equal("2026-12-04 10:00:00 UTC", EnrolmentValidity.Format(Anchors[0]));
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }
}
