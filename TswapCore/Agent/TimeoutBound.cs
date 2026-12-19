namespace TswapCore.Agent;

/// <summary>
/// A timeout that ends at a wall-clock deadline or once its length has passed on the clock nobody can set, whichever
/// comes first. The deadline alone is not enough: setting the wall clock back would extend it. The elapsed time alone
/// is not enough either: that clock stops while the machine sleeps. Made when the timeout starts.
/// </summary>
internal sealed class TimeoutBound(TimeProvider time, DateTimeOffset deadline)
{
    private readonly long _started = time.GetTimestamp();
    private readonly TimeSpan _length = deadline - time.GetUtcNow();

    /// <summary>The wall-clock deadline, as given.</summary>
    public DateTimeOffset Deadline => deadline;

    /// <summary>The time left by the stricter of the two clocks; zero or less once the timeout has ended.</summary>
    public TimeSpan Remaining
    {
        get
        {
            var byWallClock = deadline - time.GetUtcNow();
            var byElapsed = _length - time.GetElapsedTime(_started);
            return byWallClock < byElapsed ? byWallClock : byElapsed;
        }
    }

    public bool Ended => Remaining <= TimeSpan.Zero;
}
