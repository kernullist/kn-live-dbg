using System;
using System.Collections.Generic;
using System.Linq;

internal sealed class PoolWindow
{
    internal const int MaxRounds = 32, MaxUnits = 256;
    internal long Begin, CleanupComplete, End;
    internal readonly List<long> Cuts = new List<long>(); // warmup end, then each steady round end
    internal readonly List<Guid> Units = new List<Guid>();
    private readonly List<Guid> current = new List<Guid>();
    private long previous;

    internal string Add(int id, long tick, Guid unit)
    {
        if (tick <= previous || End != 0 || ((id == 2) != (unit != Guid.Empty)))
            return "marker_order_or_identity";
        previous = tick;
        switch (id)
        {
            case 1:
                if (Begin != 0) return "duplicate_begin";
                Begin = tick;
                break;
            case 2:
                if (Begin == 0 || CleanupComplete != 0 || current.Count == MaxUnits) return "work_unit_outside_round";
                current.Add(unit);
                break;
            case 3:
                if (Cuts.Count != 0 || current.Count == 0) return "invalid_warmup";
                Units.AddRange(current);
                current.Clear();
                Cuts.Add(tick);
                break;
            case 4:
                if (CleanupComplete != 0 || Cuts.Count == 0 || Cuts.Count > MaxRounds) return "invalid_steady_round";
                if (!Units.SequenceEqual(current)) return "different_workload";
                current.Clear();
                Cuts.Add(tick);
                break;
            case 5:
                if (Cuts.Count < 4 || current.Count != 0 || CleanupComplete != 0) return "incomplete_rounds";
                CleanupComplete = tick;
                break;
            case 6:
                if (CleanupComplete == 0) return "missing_cleanup";
                End = tick;
                break;
            default:
                return "unknown_marker";
        }
        return null;
    }

    internal string Coverage(long hz, int steadyMs, int followupMs)
    {
        if (End == 0) return "incomplete_markers";
        if ((Cuts.Last() - Cuts[0]) * 1000m < (decimal)steadyMs * hz) return "steady_window_too_short";
        if ((End - CleanupComplete) * 1000m < (decimal)followupMs * hz) return "followup_too_short";
        return null;
    }

    internal bool AtBoundary(long tick)
    {
        return tick == Begin || tick == CleanupComplete || tick == End || Cuts.BinarySearch(tick) >= 0;
    }

    internal PoolWindow ConvertCuts(Func<long,long> convert)
    {
        var result = new PoolWindow { Begin = convert(Begin), CleanupComplete = convert(CleanupComplete), End = convert(End) };
        result.Cuts.AddRange(Cuts.Select(convert));
        long last = result.Begin;
        foreach (long cut in result.Cuts)
        {
            if (cut <= last) return null;
            last = cut;
        }
        return last < result.CleanupComplete && result.CleanupComplete < result.End ? result : null;
    }
}

internal sealed class PoolTotal
{
    public long count { get; private set; }
    public long bytes { get; private set; }
    internal void Add(long size) { checked { ++count; bytes += size; } }
}

internal sealed class PoolIntervalExample
{
    public long birth_ns { get; private set; }
    public long? free_ns { get; private set; }
    public long bytes { get; private set; }
    public int matching_rows { get; internal set; }

    internal PoolIntervalExample(long birth, long? free, long size)
    {
        birth_ns = birth; free_ns = free; bytes = size; matching_rows = 1;
    }

    internal int Compare(long birth, long? free, long size)
    {
        int order = birth_ns.CompareTo(birth);
        if (order == 0) order = Nullable.Compare(free_ns, free);
        return order == 0 ? bytes.CompareTo(size) : order;
    }
}

internal sealed class PoolReleaseCell
{
    public PoolTotal total { get; private set; }
    public PoolIntervalExample example { get; private set; }

    internal PoolReleaseCell() { total = new PoolTotal(); }

    internal void Record(long birth, long? free, long size)
    {
        total.Add(size);
        int order = example == null ? 1 : example.Compare(birth, free, size);
        if (order > 0) example = new PoolIntervalExample(birth, free, size);
        else if (order == 0) ++example.matching_rows;
    }
}

internal sealed class PoolCohorts
{
    private const int ByLastRound = 0, DuringCleanup = 1, DuringFollowup = 2, LaterInTrace = 3, NoObservedFree = 4;
    private static readonly string[] Outcomes = { "freed_by_last_round", "freed_during_cleanup",
        "freed_during_followup", "freed_later_in_trace", "no_observed_free" };
    private readonly PoolWindow window;
    private readonly PoolTotal[] issued, live, stillOpen;
    private readonly PoolTotal warmAtLast = new PoolTotal();
    private readonly PoolTotal[] releases = Outcomes.Select(name => new PoolTotal()).ToArray();
    private readonly PoolReleaseCell[,] releaseByBirth;
    private readonly long ageNs;
    internal readonly PoolAgeRound[] Ages;

    internal PoolCohorts(PoolWindow source, bool diagnose = false, int ageMs = 0)
    {
        window = source;
        issued = Totals(); live = Totals(); stillOpen = Totals();
        if (diagnose) releaseByBirth = new PoolReleaseCell[live.Length, Outcomes.Length];
        if (ageMs > 0)
        {
            ageNs = ageMs * 1000000L;
            Ages = window.Cuts.Select(cut => new PoolAgeRound()).ToArray();
        }
    }

    private PoolTotal[] Totals()
    {
        return window.Cuts.Select(cut => new PoolTotal()).ToArray();
    }

    // Birth is strictly inside a marked work phase. An absent free is right-censored.
    internal void Record(long birth, long? free, long size)
    {
        int cohort = ~window.Cuts.BinarySearch(birth);
        issued[cohort].Add(size);
        if (Ages != null) Ages[cohort].Record(birth, free, size, window.End, ageNs);
        for (int i = cohort; i < live.Length && (!free.HasValue || free.Value > window.Cuts[i]); ++i)
            live[i].Add(size);
        long last = window.Cuts.Last();
        if (cohort == 0 && (!free.HasValue || free.Value > last)) warmAtLast.Add(size);
        int outcome;
        if (!free.HasValue) { stillOpen[cohort].Add(size); outcome = NoObservedFree; }
        else if (free.Value < last) outcome = ByLastRound;
        else if (free.Value < window.CleanupComplete) outcome = DuringCleanup;
        else if (free.Value < window.End) outcome = DuringFollowup;
        else outcome = LaterInTrace;
        releases[outcome].Add(size);
        if (releaseByBirth != null)
        {
            var cell = releaseByBirth[cohort, outcome];
            if (cell == null) releaseByBirth[cohort, outcome] = cell = new PoolReleaseCell();
            cell.Record(birth, free, size);
        }
    }

    internal List<Dictionary<string, PoolReleaseCell>> ReleasesByBirthRound()
    {
        var rounds = new List<Dictionary<string, PoolReleaseCell>>();
        for (int round = 0; round < live.Length; ++round)
        {
            var cells = new Dictionary<string, PoolReleaseCell>();
            for (int i = 0; i < Outcomes.Length; ++i)
                cells.Add(Outcomes[i], releaseByBirth[round, i] ?? new PoolReleaseCell());
            rounds.Add(cells);
        }
        return rounds;
    }

    internal object Report(string tag, int type, bool qualified)
    {
        bool increasing = true;
        for (int i = 1; i < live.Length; ++i)
            increasing &= live[i].bytes > live[i-1].bytes && stillOpen[i].count > 0;
        bool plateau = warmAtLast.bytes > 0 && live.All(x => x.bytes == warmAtLast.bytes);
        string finding = "mixed_lifetimes";
        if (!qualified) finding = "insufficient_coverage";
        else if (increasing) finding = "repeated_retention_candidate";
        else if (plateau) finding = "warmup_plateau";
        else if (releases[NoObservedFree].count == 0) finding = "all_observed_freed";
        return new {
            tag, pool_type = type, finding, born_by_round = issued, outstanding_at_round_end = live,
            no_observed_free_by_birth_round = stillOpen, warmup_still_live_at_last_round = warmAtLast,
            freed_by_last_round = releases[ByLastRound], freed_during_cleanup = releases[DuringCleanup],
            freed_during_followup = releases[DuringFollowup], freed_later_in_trace = releases[LaterInTrace],
            no_observed_free = releases[NoObservedFree]
        };
    }
}
