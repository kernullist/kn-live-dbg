// Test-only check. Evaluate each cutoff directly against the original SDK table.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Web.Script.Serialization;
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Memory;

internal static class PoolRowOracle
{
    private sealed class Life
    {
        internal long Birth, Size;
        internal long? Free;
        internal string Tag;
        internal int Type;
    }

    private static long? Relative(TraceTimestamp? t)
    {
        if (!t.HasValue || !t.Value.HasValue ||
            t.Value.Context.ClockType != TraceClockType.PerformanceCounter) return null;
        return t.Value.RelativeTimestamp.Nanoseconds;
    }

    private static long[] Totals(IEnumerable<Life> values)
    {
        return new[] { values.LongCount(), values.Sum(v => v.Size) };
    }

    private static object Cell(IEnumerable<Life> values)
    {
        var members = values.ToList();
        var first = members.GroupBy(x => new { x.Birth, x.Free, x.Size })
            .OrderBy(x => x.Key.Birth).ThenBy(x => x.Key.Free).ThenBy(x => x.Key.Size).FirstOrDefault();
        return new { sums = Totals(members), example = first == null ? null :
            new long?[] { first.Key.Birth, first.Key.Free, first.Key.Size, first.Count() } };
    }

    private static object AgeCell(IEnumerable<Life> subset, long end, long age)
    {
        var members = subset.ToList();
        BigInteger sum = 0;
        foreach (var life in members)
        {
            var until = BigInteger.Min((BigInteger)life.Birth + age, life.Free ?? end);
            sum += (until - life.Birth) * life.Size;
        }
        return new { members = Cell(members), age_exposure_byte_ns = sum.ToString(CultureInfo.InvariantCulture) };
    }

    private static object AgeTable(IEnumerable<Life> group, long[] times, long[] cuts, long end, long age)
    {
        return cuts.Select((cut, index) => {
            var members = group.Where(x => x.Birth > times[index] && x.Birth < cut).ToArray();
            return new[] {
                AgeCell(members.Where(x => x.Free.HasValue && x.Free.Value <= (decimal)x.Birth + age), end, age),
                AgeCell(members.Where(x => x.Free.HasValue && x.Free.Value > (decimal)x.Birth + age), end, age),
                AgeCell(members.Where(x => !x.Free.HasValue && end >= (decimal)x.Birth + age), end, age),
                AgeCell(members.Where(x => !x.Free.HasValue && end < (decimal)x.Birth + age), end, age)
            };
        });
    }

    private static int Main(string[] args)
    {
        int pid = Int32.Parse(args[1]), tid = Int32.Parse(args[2]);
        long[] times = args[3].Split(',').Select(x => Int64.Parse(x, CultureInfo.InvariantCulture)).ToArray();
        long start, release, end;
        long[] cuts;
        string wpt = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "wpt");
        var settings = new TraceProcessorSettings { ToolkitPath = wpt, CatalogPath = Path.Combine(wpt, "Catalog"),
            AllowLostEvents = false, AllowTimeInversion = false };
        var covered = new List<Life>();
        using (var trace = TraceProcessor.Create(args[0], settings))
        {
            trace.UseProcesses();
            trace.UseThreads();
            var pool = trace.UsePoolAllocations();
            var clock = trace.UseTraceTimestampContext();
            trace.Process();
            times = times.Select(q => clock.GetRelativeTimestamp(new TraceTimestampValue(q)).Nanoseconds).ToArray();
            start = times.First(); release = times[times.Length-2]; end = times.Last();
            cuts = times.Skip(1).Take(times.Length-3).ToArray();
            foreach (var r in pool.Result.Intervals)
            {
                long? b = Relative(r.AllocateTimestamp);
                if (!b.HasValue || b <= start || b >= cuts.Last() || r.Thread == null || r.Thread.Id != tid ||
                    r.Process == null || r.Process.Id != pid) continue;
                var f = Relative(r.FreeTimestamp);
                if (r.AllocationCount != 1 || r.AllocationRange.Size.Bytes <= 0 ||
                    times.Contains(b.Value) || (f.HasValue && (f < b || times.Contains(f.Value)))) return 1;
                covered.Add(new Life { Birth = b.Value, Free = f, Size = r.AllocationRange.Size.Bytes,
                    Tag = r.Tag, Type = (int)r.PoolType.RawType });
            }
        }
        var groups = covered.GroupBy(x => new { tag = x.Tag, pool_type = x.Type })
            .OrderBy(g => g.Key.tag, StringComparer.Ordinal).ThenBy(g => g.Key.pool_type).ToArray();
        var sums = groups.Select(g => new {
            g.Key.tag, g.Key.pool_type,
            born = cuts.Select((c, i) => Totals(g.Where(x => x.Birth > times[i] && x.Birth < c))),
            live = cuts.Select(c => Totals(g.Where(x => x.Birth < c && (!x.Free.HasValue || x.Free > c)))),
            open_by_birth = cuts.Select((c, i) => Totals(g.Where(x => x.Birth > times[i] && x.Birth < c && !x.Free.HasValue))),
            free_work = Totals(g.Where(x => x.Free < cuts.Last())),
            cleanup = Totals(g.Where(x => x.Free > cuts.Last() && x.Free < release)),
            followup = Totals(g.Where(x => x.Free > release && x.Free < end)),
            late = Totals(g.Where(x => x.Free > end)), open = Totals(g.Where(x => !x.Free.HasValue))
        });
        var json = new JavaScriptSerializer();
        if (args.Length == 5 || args.Length == 6)
        {
            var diagnosed = args[4].Split(',').Select(s => {
                int index = Int32.Parse(s, CultureInfo.InvariantCulture);
                var g = groups[index];
                var byBirth = cuts.Select((c, i) => {
                    var births = g.Where(x => times[i] < x.Birth && x.Birth < c);
                    return new[] { Cell(births.Where(x => x.Free < cuts.Last())),
                        Cell(births.Where(x => x.Free > cuts.Last() && x.Free < release)),
                        Cell(births.Where(x => x.Free > release && x.Free < end)),
                        Cell(births.Where(x => x.Free > end)), Cell(births.Where(x => !x.Free.HasValue)) };
                });
                return new { index, g.Key.tag, g.Key.pool_type, byBirth };
            });
            if (args.Length == 6)
            {
                long age = Int32.Parse(args[5], CultureInfo.InvariantCulture) * 1000000L;
                int selected = Int32.Parse(args[4], CultureInfo.InvariantCulture);
                var age_oracle = AgeTable(groups[selected], times, cuts, end, age);
                Console.WriteLine(json.Serialize(new { schema = "kn.pool_lifetime_age_oracle.v1", times, sums, diagnosed, age_oracle }));
            }
            else Console.WriteLine(json.Serialize(new { schema = "kn.pool_lifetime_diagnosis_oracle.v1", times, sums, diagnosed }));
        }
        else Console.WriteLine(json.Serialize(new { schema = "kn.pool_lifetime_oracle.v1", times, sums }));
        return 0;
    }
}
