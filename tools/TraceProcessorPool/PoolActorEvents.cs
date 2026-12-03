using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using Microsoft.Windows.EventTracing;

// Read only lifecycle IDs from the classic process and thread records in the same ETL.
internal sealed class PoolActorEvents
{
    private static readonly Guid ProcessProvider = new Guid("3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c");
    private static readonly Guid ThreadProvider = new Guid("3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c");
    internal static readonly Guid[] Providers = { ProcessProvider, ThreadProvider };
    private const int Limit = 65536;

    private sealed class Transition
    {
        internal bool Thread;
        internal int Code, Pid, Tid, Logger, Ordinal;
        internal long Tick;
    }
    private readonly List<Transition> events = new List<Transition>();
    private int unsupported;
    internal object Counts { get { return new { captured = events.Count, unsupported }; } }

    internal void Read(EventContext ctx)
    {
        var e = ctx.Event;
        bool thread = e.ProviderId == ThreadProvider;
        if ((!thread && e.ProviderId != ProcessProvider) || e.Id < 1 || e.Id > 4) return;
        var pointers = e.Flags & (TraceEventHeaderFlags.Has32BitHeader | TraceEventHeaderFlags.Has64BitHeader);
        int width = pointers == TraceEventHeaderFlags.Has32BitHeader ? 4 : pointers == TraceEventHeaderFlags.Has64BitHeader ? 8 : 0;
        var data = e.Data;
        bool layout = thread ? e.Version == 3 && data.Length >= 16 + 7*width :
            e.Version >= 2 && e.Version <= 4 && data.Length >= width + 16 + (e.Version >= 3 ? width : 0) + (e.Version == 4 ? 4 : 0);
        long? tick = TraceProcessorPool.Tick(e.Timestamp);
        if (!e.IsClassic || width == 0 || !layout || !tick.HasValue || events.Count == Limit) { ++unsupported; return; }
        events.Add(new Transition { Thread = thread, Code = e.Id, Tick = tick.Value, Logger = e.LoggerId, Ordinal = events.Count + 1,
            Pid = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(thread ? 0 : width, 4)),
            Tid = thread ? BinaryPrimitives.ReadInt32LittleEndian(data.Slice(4, 4)) : 0 });
    }

    private Transition Start(bool thread, int id, long begin, long end)
    {
        var rows = events.Where(e => e.Thread == thread && (thread ? e.Tid : e.Pid) == id && e.Tick <= end)
                         .OrderBy(e => e.Tick).ThenBy(e => e.Ordinal).ToArray();
        if (rows.Length == 0) return null;
        var last = rows[rows.Length-1];
        if (last.Code != 1 || last.Tick >= begin) return null;
        if (rows.Length > 1)
        {
            var prev = rows[rows.Length-2];
            if (prev.Tick == last.Tick || prev.Code == 1 || prev.Code == 3) return null;
        }
        return last;
    }

    internal string Bind(int pid, int tid, long begin, long end, out object evidence)
    {
        evidence = null;
        if (unsupported != 0) return "unqualified_lifecycle_records";
        var p = Start(false, pid, begin, end);
        var t = Start(true, tid, begin, end);
        if (p == null) return "process_generation_not_bracketed";
        if (t == null) return "thread_generation_not_bracketed";
        if (t.Pid != pid || p.Logger != t.Logger || p.Tick > t.Tick) return "conflicting_actor_generations";
        evidence = new { process_create_qpc = p.Tick, thread_create_qpc = t.Tick, process_start_row = p.Ordinal,
            thread_start_row = t.Ordinal, kernel_logger = p.Logger };
        return null;
    }
}
