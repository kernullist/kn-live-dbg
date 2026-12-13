using System;
using System.Globalization;
using System.Numerics;

// These intervals use the same relative nanoseconds as the workload markers.
// A recorded free can resolve a lifetime even after the final marker.
internal sealed class PoolAgeRound
{
    internal sealed class Cell
    {
        private readonly PoolReleaseCell observations = new PoolReleaseCell();
        private BigInteger exposure;

        public PoolTotal total { get { return observations.total; } }
        public PoolIntervalExample example { get { return observations.example; } }
        public string age_exposure_byte_ns { get { return exposure.ToString(CultureInfo.InvariantCulture); } }

        internal void Add(long birth, long? free, long size, long duration)
        {
            observations.Record(birth, free, size);
            exposure += (BigInteger)size * duration;
        }
    }

    public Cell freed_by_age { get; private set; }
    public Cell freed_after_age { get; private set; }
    public Cell unfreed_at_age { get; private set; }
    public Cell age_censored { get; private set; }

    internal PoolAgeRound()
    {
        freed_by_age = new Cell();
        freed_after_age = new Cell();
        unfreed_at_age = new Cell();
        age_censored = new Cell();
    }

    internal void Record(long birth, long? free, long size, long end, long age)
    {
        // Subtract before clipping without overflowing signed trace timestamps.
        decimal elapsed = (decimal)(free ?? end) - birth;
        if (elapsed < 0 || age <= 0) throw new ArgumentOutOfRangeException();
        Cell target;
        if (free.HasValue) target = elapsed <= age ? freed_by_age : freed_after_age;
        else target = elapsed < age ? age_censored : unfreed_at_age;
        target.Add(birth, free, size, (long)Math.Min(elapsed, age));
    }
}
