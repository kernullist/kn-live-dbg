using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Events;
using Microsoft.Windows.EventTracing.Memory;
using Microsoft.Windows.EventTracing.Processes;

internal static class TraceProcessorPool
{
    internal static readonly Guid Provider = new Guid("5e4181bc-8b62-4dfc-aebb-d598a186fa0a");
    private const int MaxRows = 2000000, MaxGroups = 256;

    internal static long? Tick(TraceTimestamp? stamp)
    {
        if (!stamp.HasValue || !stamp.Value.HasValue || stamp.Value.IsPartial ||
            stamp.Value.Context.ClockType != TraceClockType.PerformanceCounter) return null;
        return stamp.Value.Value.RawValue;
    }

    // Pool intervals can retain the trace-relative timestamp without its original counter value.
    private static long? Relative(TraceTimestamp? stamp)
    {
        if (!stamp.HasValue || !stamp.Value.HasValue || stamp.Value.Context.ClockType != TraceClockType.PerformanceCounter) return null;
        return stamp.Value.RelativeTimestamp.Nanoseconds;
    }

    private sealed class Actor
    {
        internal int Pid, Tid;
    }

    private static string ReadMarkers(IReadOnlyList<IGenericEvent> events, ITraceTimestampContext clock, Guid activity, PoolWindow window,
                                      Dictionary<string, object> result, out Actor actor)
    {
        actor = null;
        int selected = 0;
        foreach (var e in events)
        {
            if (e.ProviderId != Provider || e.ActivityId != activity) continue;
            result["selected_marker_rows"] = ++selected;
            var tick = Tick(e.Timestamp);
            if (!tick.HasValue || Relative(e.Timestamp) != clock.GetRelativeTimestamp(new TraceTimestampValue(tick.Value)).Nanoseconds ||
                e.Version != 1 || e.Channel != 0 || e.Opcode != 0 || e.Task != 1 || e.Level != 4 || e.Keyword != 1)
                return "marker_descriptor_or_clock";
            if (actor == null)
            {
                if (e.ProcessId <= 0 || e.ThreadId <= 0) return "marker_actor_unavailable";
                actor = new Actor { Pid = e.ProcessId, Tid = e.ThreadId };
            }
            if (e.ProcessId != actor.Pid || e.ThreadId != actor.Tid)
                return "marker_actor_changed";
            string issue = window.Add(e.Id, tick.Value, e.RelatedActivityId.GetValueOrDefault());
            if (issue != null) return issue;
        }
        return selected == 0 ? "activity_not_observed" : null;
    }

    private static string Summarize(IReadOnlyList<IPoolAllocationInterval> rows, PoolWindow w, Actor actor,
                                    Dictionary<string, object> result, string coverage, int? diagnosisGroup, int ageMs)
    {
        var groups = new Dictionary<Tuple<string,int>, PoolCohorts>();
        int noBirth = 0, outside = 0, different = 0, unattributed = 0, unusable = 0, selected = 0;
        int absentBirth = 0, relativeBirth = 0, relativeFree = 0;
        long last = w.Cuts.Last();
        foreach (var row in rows)
        {
            var born = Relative(row.AllocateTimestamp);
            if (!born.HasValue)
            {
                if (!row.AllocateTimestamp.HasValue) ++absentBirth;
                if (row.AllocateTimestamp.HasValue && row.Thread != null && row.Thread.Id == actor.Tid) ++unusable;
                else ++noBirth;
                continue;
            }
            if (born < w.Begin || born > last) { ++outside; continue; }
            if (row.Thread == null || row.Process == null)
            {
                if ((row.Process != null && row.Process.Id == actor.Pid) ||
                    (row.Thread != null && row.Thread.Id == actor.Tid)) ++unusable;
                else ++unattributed;
                continue;
            }
            if (row.Thread.Id != actor.Tid || row.Process.Id != actor.Pid) { ++different; continue; }
            var free = Relative(row.FreeTimestamp);
            long size = row.AllocationRange.Size.Bytes;
            if (row.Thread.ProcessId != actor.Pid || row.AllocationCount != 1 || size <= 0 ||
                String.IsNullOrEmpty(row.Tag) || row.Tag.Length > 4 || w.AtBoundary(born.Value) ||
                (row.FreeTimestamp.HasValue && (!free.HasValue || free < born || w.AtBoundary(free.Value))))
            {
                ++unusable;
                continue;
            }
            var key = Tuple.Create(row.Tag, (int)row.PoolType.RawType);
            PoolCohorts group;
            if (!groups.TryGetValue(key, out group))
            {
                if (groups.Count == MaxGroups) return "group_limit";
                groups.Add(key, group = new PoolCohorts(w, diagnosisGroup.HasValue, ageMs));
            }
            group.Record(born.Value, free, size);
            if (row.AllocateTimestamp.Value.IsPartial) ++relativeBirth;
            if (row.FreeTimestamp.HasValue && row.FreeTimestamp.Value.IsPartial) ++relativeFree;
            ++selected;
        }
        result["pool_row_counts"] = new {
            total = rows.Count, without_qualified_birth = noBirth, outside_work = outside,
            other_actor = different, unattributed_host = unattributed, unusable_target = unusable, selected
        };
        result["pool_clock_rows"] = new { absent_birth_timestamp = absentBirth, selected_birth_relative_only = relativeBirth,
            selected_free_relative_only = relativeFree };
        string reason = coverage ?? (unusable > 0 ? "incomplete_target_intervals" :
                        selected == 0 ? "no_qualified_thread_allocations" : null);
        var ordered = groups.OrderBy(x => x.Key.Item1, StringComparer.Ordinal).ThenBy(x => x.Key.Item2);
        if (diagnosisGroup.HasValue)
        {
            result["group_count"] = groups.Count;
            if (reason != null) return reason;
            if (diagnosisGroup.Value >= groups.Count) return "group_not_observed";
            var group = ordered.ElementAt(diagnosisGroup.Value);
            result["selected_group"] = group.Value.Report(group.Key.Item1, group.Key.Item2, true);
            result["releases_by_birth_round"] = group.Value.ReleasesByBirthRound();
            if (ageMs > 0) result["age_by_birth_round"] = group.Value.Ages;
        }
        else
        {
            // Bound the three per-round arrays before serializing the entire study.
            if (groups.Count * w.Cuts.Count > 4096) return "projection_limit";
            result["pool_groups"] = ordered.Select(x => x.Value.Report(x.Key.Item1, x.Key.Item2, reason == null)).ToList();
        }
        return reason;
    }

    private static string Analyze(string path, Guid activity, int steadyMs, int followupMs, int? diagnosisGroup,
                                  int ageMs, Dictionary<string, object> result)
    {
        string toolkit = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "wpt");
        var settings = new TraceProcessorSettings { ToolkitPath = toolkit, CatalogPath = Path.Combine(toolkit, "Catalog"),
            AllowLostEvents = true, AllowTimeInversion = false };
        using (var trace = TraceProcessor.Create(path, settings))
        {
            var metadata = trace.UseMetadata();
            var clock = trace.UseTraceTimestampContext();
            var markers = trace.UseGenericEvents(new[] { Provider });
            var pool = trace.UsePoolAllocations();
            trace.UseProcesses();
            trace.UseThreads();
            var lifetimes = new PoolActorEvents();
            trace.Use(PoolActorEvents.Providers, lifetimes.Read);
            trace.Process();
            long hz = checked((long)metadata.PerformanceCounterFrequency.Hertz);
            result["qpc_hz"] = hz;
            result["lost_events"] = metadata.LostEventCount;
            result["lost_buffers"] = metadata.LostBufferCount;
            result["marker_table_rows"] = markers.Result.Events.Count;
            result["pool_table_rows"] = pool.Result.Intervals.Count;
            result["actor_lifecycle_rows"] = lifetimes.Counts;
            result["loaded_processing_modules"] = TraceProcessorModules.Loaded(toolkit, new[] {
                typeof(TraceProcessor).Assembly, typeof(IGenericEvent).Assembly, typeof(IPoolAllocationInterval).Assembly,
                typeof(IProcess).Assembly });
            if (metadata.LostEventCount != 0 || metadata.LostBufferCount != 0) return "trace_loss";
            if (hz <= 0 || metadata.ClockType != TraceClockType.PerformanceCounter || clock.IsPartial ||
                clock.ClockType != TraceClockType.PerformanceCounter) return "unqualified_trace_clock";
            if (markers.Result.Events.Count > MaxRows || pool.Result.Intervals.Count > MaxRows) return "table_limit";
            var w = new PoolWindow();
            Actor actor;
            string issue = ReadMarkers(markers.Result.Events, clock, activity, w, result, out actor);
            if (issue != null) return issue;
            if (w.End == 0) return "incomplete_markers";
            object generation;
            issue = lifetimes.Bind(actor.Pid, actor.Tid, w.Begin, w.End, out generation);
            if (issue != null) return issue;
            var relative = w.ConvertCuts(t => clock.GetRelativeTimestamp(new TraceTimestampValue(t)).Nanoseconds);
            if (relative == null) return "ambiguous_marker_conversion";
            result["work_window"] = new { process_id = actor.Pid, thread_id = actor.Tid, actor_generation = generation,
                begin_qpc = w.Begin, round_end_qpc = w.Cuts, cleanup_complete_qpc = w.CleanupComplete,
                observation_end_qpc = w.End, ordered_unit_ids = w.Units, clock_reference_qpc = clock.ReferenceValue.RawValue,
                clock_reference_ns = clock.GetRelativeTimestamp(clock.ReferenceValue).Nanoseconds,
                begin_ns = relative.Begin, round_end_ns = relative.Cuts, cleanup_complete_ns = relative.CleanupComplete,
                observation_end_ns = relative.End };
            return Summarize(pool.Result.Intervals, relative, actor, result,
                             relative.Coverage(1000000000L, steadyMs, followupMs), diagnosisGroup, ageMs);
        }
    }

    private static int Main(string[] args)
    {
        bool faults = args.Length == 5 && args[2] == "--hard-faults";
        if ((args.Length == 3 && args[2] == "--system-memory") || faults)
        {
            uint left = 0, right = 0;
            if (faults && (!UInt32.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out left) ||
                           !UInt32.TryParse(args[4], NumberStyles.None, CultureInfo.InvariantCulture, out right) ||
                           left == 0 || right == 0 || left == UInt32.MaxValue || right == UInt32.MaxValue || left == right))
                return 2;
            try { return SystemMemory.Run(args[0], args[1], left, right); }
            catch (Exception error) { Console.Error.WriteLine(error.GetType().FullName); return 1; }
        }
        Guid activity;
        int steadyMs, followupMs, groupIndex = 0, ageMs = 0;
        if (args.Length < 5 || args.Length > 7 || !Guid.TryParseExact(args[2], "D", out activity) || activity == Guid.Empty ||
            !Int32.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out steadyMs) || steadyMs <= 0 ||
            !Int32.TryParse(args[4], NumberStyles.None, CultureInfo.InvariantCulture, out followupMs) || followupMs <= 0 ||
            (args.Length >= 6 && (!Int32.TryParse(args[5], NumberStyles.None, CultureInfo.InvariantCulture, out groupIndex) ||
                                   groupIndex < 0 || groupIndex >= MaxGroups)) ||
            (args.Length == 7 && (!Int32.TryParse(args[6], NumberStyles.None, CultureInfo.InvariantCulture, out ageMs) ||
                                  ageMs <= 0))) return 2;
        int? diagnosisGroup = args.Length >= 6 ? (int?)groupIndex : null;
        try
        {
            using (var source = new FileStream(args[0], FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var sha = SHA256.Create())
            {
                if (source.Length < 1 || source.Length > 512L * 1024 * 1024) return 2;
                string pin = BitConverter.ToString(sha.ComputeHash(source)).Replace("-", "").ToLowerInvariant();
                if (pin != args[1]) return 2;
                var result = new Dictionary<string, object> {
                    { "schema", diagnosisGroup.HasValue ? "kn.pool_lifetime_diagnosis_rows.v1" : "kn.pool_lifetime_rows.v1" },
                    { "source_sha256", pin }, { "activity_id", activity }, { "min_steady_ms", steadyMs },
                    { "min_followup_ms", followupMs }, { "selected_marker_rows", 0 }
                };
                if (diagnosisGroup.HasValue)
                {
                    result["group_index"] = groupIndex;
                    result["group_count"] = null;
                    result["selected_group"] = null;
                    result["releases_by_birth_round"] = null;
                }
                else result["pool_groups"] = new object[0];
                if (ageMs > 0)
                {
                    result["schema"] = "kn.pool_lifetime_age_rows.v1";
                    result["pool_age_ms"] = ageMs;
                    result["age_by_birth_round"] = null;
                }
                string reason = Analyze(args[0], activity, steadyMs, followupMs, diagnosisGroup, ageMs, result);
                result["status"] = reason == null ? "measured" : "partial";
                result["reason"] = reason;
                Console.WriteLine(new JavaScriptSerializer { MaxJsonLength = 1024 * 1024 }.Serialize(result));
                return 0;
            }
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.GetType().FullName);
            return 1;
        }
    }
}
