using System.Collections.Generic;
using System.IO;
using System.Web.Script.Serialization;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;

// Independent time selection on the pinned single-logger comparison traces.
internal static class DirectoryDispatchEvidence
{
#pragma warning disable 618
    private static long Tick(TraceEvent e) { return e.TimeStampQPC; }
#pragma warning restore 618

    internal static int Write(string path, TextWriter writer, int issuer, long done, int cpu, int pid, int tid)
    {
        using (var source = new ETWTraceEventSource(path))
        {
            long? priorIssuer = null, nextIssuer = null, priorCpu = null, nextCpu = null, readyTick = null, cpuInAtReady = null;
            int? priorState = null, priorReason = null, previousTid = null, nextOldTid = null, readyCpu = null;
            var lastSwitch = new Dictionary<int, long>();
            var lifetime = new List<object>();
            source.Kernel.ThreadCSwitch += e =>
            {
                long t = Tick(e);
                lastSwitch[e.ProcessorNumber] = t;
                if (e.ProcessorNumber == cpu)
                {
                    if (t < done) { priorCpu = t; previousTid = e.NewThreadID; }
                    if (t > done && !nextCpu.HasValue) { nextCpu = t; nextOldTid = e.OldThreadID; }
                }
                if (t < done && (e.OldThreadID == issuer || e.NewThreadID == issuer))
                {
                    priorIssuer = t;
                    priorState = e.OldThreadID == issuer ? (int?)e.OldThreadState : null;
                    priorReason = e.OldThreadID == issuer ? (int?)e.OldThreadWaitReason : null;
                }
                if (t > done && e.NewThreadID == issuer && !nextIssuer.HasValue) { nextIssuer = t; }
            };
            source.Kernel.DispatcherReadyThread += e =>
            {
                long t = Tick(e);
                if (e.AwakenedThreadID != issuer || nextIssuer.HasValue || t <= done) { return; }
                readyTick = t;
                readyCpu = e.ProcessorNumber;
                long previous;
                cpuInAtReady = lastSwitch.TryGetValue(e.ProcessorNumber, out previous) ? (long?)previous : null;
            };
            System.Action<ThreadTraceData> boundary = e =>
            {
                if (e.ThreadID == issuer || e.ThreadID == tid)
                { lifetime.Add(new { tick = Tick(e), tid = e.ThreadID, pid = e.ProcessID, opcode = (int)e.Opcode }); }
            };
            source.Kernel.ThreadStart += boundary;
            source.Kernel.ThreadStop += boundary;
            source.Kernel.ThreadDCStart += boundary;
            source.Kernel.ThreadDCStop += boundary;
            if (!source.Process() || source.EventsLost != 0) { return 1; }
            writer.WriteLine(new JavaScriptSerializer().Serialize(new
            {
                lifetime_witness = "directory_dispatch", completion_qpc = done, completion_cpu = cpu,
                completion_header_pid = pid, completion_header_tid = tid, priorIssuer, nextIssuer, priorState,
                priorReason, priorCpu, nextCpu, previousTid, nextOldTid, readyTick, readyCpu, cpuInAtReady, lifetime
            }));
            return 0;
        }
    }
}
