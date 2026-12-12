using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Cpu;

// Select CSwitch pairs and CPU table rows independently, on the next dispatch CPUs.
internal sealed class DispatchSlices
{
    private const int Limit = 768;
    private static readonly Guid ThreadProvider = new Guid("3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c");
    private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;
    private readonly Dictionary<int, List<Tuple<long,long>>> ranges = new Dictionary<int, List<Tuple<long,long>>>();
    private readonly Dictionary<int, Edge> previous = new Dictionary<int, Edge>();
    private readonly List<object> pairs = new List<object>();
    private readonly HashSet<uint> needed = new HashSet<uint>();
    private readonly List<Boundary> lifetimes = new List<Boundary>();
    private int order, switches, unsupported, selected;

    private sealed class Edge
    {
        public int switch_row, processor_row, sequence, cpu, logger_id, version;
        public long qpc;
        public uint incoming_tid, outgoing_tid;
        public int incoming_priority, outgoing_priority;
    }

    private sealed class Boundary
    {
        public int boundary_row, sequence, opcode, logger_id;
        public long qpc;
        public uint tid, pid;
    }

    private bool Add(string key)
    {
        var parts = key.Split(',');
        ushort cpu;
        long begin, end;
        if (parts.Length != 3 || !UInt16.TryParse(parts[0], NumberStyles.None, Invariant, out cpu) ||
            !Int64.TryParse(parts[1], NumberStyles.None, Invariant, out begin) ||
            !Int64.TryParse(parts[2], NumberStyles.None, Invariant, out end) || begin <= 0 || begin >= end)
            return false;
        if (!ranges.ContainsKey(cpu)) ranges[cpu] = new List<Tuple<long,long>>();
        ranges[cpu].Add(Tuple.Create(begin, end));
        return true;
    }

    private bool Selected(int cpu, long a, long b)
    {
        List<Tuple<long,long>> list;
        if (!ranges.TryGetValue(cpu, out list)) return false;
        foreach (var range in list)
        {
            if (range.Item1 >= b) break;
            if (range.Item2 > a) return true;
        }
        return false;
    }

    private static long? Counter(TraceTimestamp? t)
    {
        return t.HasValue && t.Value.HasValue && !t.Value.IsPartial &&
               t.Value.Context.ClockType == TraceClockType.PerformanceCounter ? t.Value.Value.RawValue : (long?)null;
    }

    private void Read(EventContext context)
    {
        var e = context.Event;
        if (e.ProviderId != ThreadProvider || (e.Id != 36 && (e.Id < 1 || e.Id > 4))) return;
        ++order;
        var data = e.Data;
        long? time = Counter(e.Timestamp);
        var width = e.Flags & (TraceEventHeaderFlags.Has64BitHeader | TraceEventHeaderFlags.Has32BitHeader);
        if (!e.IsClassic || !time.HasValue || time.Value <= 0 || width != TraceEventHeaderFlags.Has64BitHeader ||
            (e.Id == 36 ? e.Version < 2 || e.Version > 5 || data.Length != (e.Version == 5 ? 28 : 24) ||
                          (e.Flags & TraceEventHeaderFlags.ProcessorIndex) == 0 || e.Processor < 0 || e.Processor > UInt16.MaxValue
                        : e.Version != 3 || data.Length < 72))
        {
            ++unsupported;
            return;
        }
        if (e.Id == 36)
        {
            ++switches;
            if (!ranges.ContainsKey(e.Processor)) return;
        }
        else if (lifetimes.Count >= 262144) { ++unsupported; return; }
        var prefix = data.Slice(0, 8).ToArray();
        uint first = BitConverter.ToUInt32(prefix, 0), second = BitConverter.ToUInt32(prefix, 4);
        if (e.Id != 36)
        {
            lifetimes.Add(new Boundary { boundary_row = lifetimes.Count + 1, sequence = order, opcode = e.Id,
                                         logger_id = e.LoggerId, qpc = time.Value, tid = second, pid = first });
            return;
        }
        Edge prior;
        previous.TryGetValue(e.Processor, out prior);
        var edge = new Edge { switch_row = switches, processor_row = prior == null ? 1 : prior.processor_row + 1,
            sequence = order, cpu = e.Processor, logger_id = e.LoggerId, version = e.Version, qpc = time.Value,
            incoming_tid = first, outgoing_tid = second, incoming_priority = unchecked((sbyte)data[8]),
            outgoing_priority = unchecked((sbyte)data[9]) };
        previous[e.Processor] = edge;
        if (prior == null) return;
        if (prior.qpc > edge.qpc) { ++unsupported; return; }
        if (!Selected(edge.cpu, prior.qpc, edge.qpc)) return;
        if (++selected > Limit) return;
        pairs.Add(new { dispatch_begin = prior, dispatch_end = edge });
        if (prior.incoming_tid != 0) needed.Add(prior.incoming_tid);
    }

    private object Project(string path, long bytes, string pin, string[] keys)
    {
        string kit = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "wpt");
        var settings = new TraceProcessorSettings { ToolkitPath = kit, CatalogPath = Path.Combine(kit, "Catalog"),
            AllowLostEvents = false, AllowTimeInversion = false };
        using (var trace = TraceProcessor.Create(path, settings))
        {
            var meta = trace.UseMetadata();
            var cpu = trace.UseCpuSchedulingData();
            trace.Use(new[] { ThreadProvider }, Read);
            trace.Process();
            var table = cpu.Result.CpuTimeSlices;
            var slices = new List<object>();
            var bounds = new List<Boundary>();
            int matches = 0;
            string reason = null;
            if (meta.LostEventCount != 0 || meta.LostBufferCount != 0) reason = "trace_loss";
            else if (meta.ClockType != TraceClockType.PerformanceCounter) reason = "clock_unqualified";
            else if (unsupported > 0) reason = "dispatch_format_unavailable";
            else if (selected > Limit) reason = "dispatch_slice_limit";
            else
            {
                foreach (var boundary in lifetimes)
                {
                    if (!needed.Contains(boundary.tid)) continue;
                    if (bounds.Count == 2 * Limit) { reason = "dispatch_boundary_limit"; break; }
                    bounds.Add(boundary);
                }
                for (int i = 0; i < table.Count && reason == null; ++i)
                {
                    var item = table[i];
                    if (!ranges.ContainsKey(item.Processor)) continue;
                    long? start = Counter(item.StartTime), end = Counter(item.StopTime);
                    if (!start.HasValue || !end.HasValue || start > end)
                    { reason = "dispatch_time_unqualified"; break; }
                    if (!Selected(item.Processor, start.Value, end.Value)) continue;
                    if (++matches > Limit) { reason = "dispatch_slice_limit"; break; }
                    if (item.SwitchIn == null || item.SwitchOut == null) { reason = "dispatch_endpoints_unavailable"; break; }
                    slices.Add(new {
                        dispatch_slice_row = i + 1, cpu = item.Processor, start_qpc = start, stop_qpc = end,
                        incoming_tid = unchecked((uint)item.SwitchIn.ThreadId), outgoing_tid = unchecked((uint)item.SwitchOut.ThreadId),
                        tid = (uint?)item.Thread?.Id, pid = (uint?)item.Process?.Id, thread_pid = (uint?)item.Thread?.ProcessId,
                        created = Counter(item.Thread?.CreateTime), exited = Counter(item.Thread?.ExitTime)
                    });
                }
            }
            var loaded = Array.FindAll(AppDomain.CurrentDomain.GetAssemblies(), assembly =>
                !assembly.IsDynamic && File.Exists(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, assembly.GetName().Name + ".dll")));
            return new {
                schema = "kn.dispatch_slices.v1", source_sha256 = pin, source_bytes = bytes,
                qpc_hz = checked((long)meta.PerformanceCounterFrequency.Hertz), lost_events = meta.LostEventCount,
                lost_buffers = meta.LostBufferCount, requested_ranges = keys, provider = ThreadProvider,
                loaded_processing_modules = TraceProcessorModules.Loaded(kit, loaded),
                switch_rows = switches, boundary_rows = lifetimes.Count, slice_rows = table.Count,
                selected_pairs = selected, selected_slices = matches, unsupported_count = unsupported,
                reason, pairs, boundaries = bounds, slices
            };
        }
    }

    internal static int Run(string[] args)
    {
        if (args.Length < 4 || args.Length > 131) return 2;
        var query = new DispatchSlices();
        var keys = new string[args.Length-3];
        Array.Copy(args, 3, keys, 0, keys.Length);
        foreach (var key in keys) if (!query.Add(key)) return 2;
        foreach (var list in query.ranges.Values) list.Sort();
        using (var file = new FileStream(args[0], FileMode.Open, FileAccess.Read, FileShare.Read))
        using (var sha = SHA256.Create())
        {
            if (file.Length < 1 || file.Length > 512L * 1024 * 1024) return 2;
            string pin = BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "").ToLowerInvariant();
            if (pin != args[2]) return 2;
            var result = query.Project(args[0], file.Length, pin, keys);
            Console.WriteLine(new JavaScriptSerializer { MaxJsonLength = 1024 * 1024 - 2 }.Serialize(result));
            return 0;
        }
    }
}
