using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Memory;
using Microsoft.Windows.EventTracing.Processes;

// Project only the requested payload thread IDs. Preserve original SDK ordinals.
internal static class HardFaultRows
{
    internal static object Analyze(string path, string pin, long length, uint left, uint right)
    {
        string toolkit = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "wpt");
        var settings = new TraceProcessorSettings { ToolkitPath = toolkit, CatalogPath = Path.Combine(toolkit, "Catalog"),
            AllowLostEvents = true, AllowTimeInversion = false };
        using (var trace = TraceProcessor.Create(path, settings))
        {
            var meta = trace.UseMetadata();
            var clock = trace.UseTraceTimestampContext();
            var table = trace.UseHardFaults();
            trace.Process();
            var rows = table.Result.Faults;
            long hz = checked((long)meta.PerformanceCounterFrequency.Hertz);
            var selected = new List<object>();
            string reason = null;
            if (meta.LostEventCount != 0 || meta.LostBufferCount != 0) reason = "trace_loss";
            else if (hz <= 0 || meta.ClockType != TraceClockType.PerformanceCounter || clock.IsPartial ||
                     clock.ClockType != TraceClockType.PerformanceCounter) reason = "clock_unqualified";
            else if (rows.Count > 32768) reason = "fault_table_limit";
            else
            {
                for (int i = 0; i < rows.Count; ++i)
                {
                    var r = rows[i];
                    if (r.FaultingThread == null) { reason = "sdk_fault_thread_unavailable"; break; }
                    uint tid = unchecked((uint)r.FaultingThread.Id);
                    if (tid != left && tid != right) continue;
                    if (selected.Count == 256) { reason = "fault_selection_limit"; break; }
                    if (r.FaultingProcess == null || !r.Timestamp.HasValue ||
                        r.Timestamp.Context.ClockType != TraceClockType.PerformanceCounter)
                    {
                        reason = "sdk_fault_context_unavailable";
                        break;
                    }
                    selected.Add(new {
                        fault_table_row = i+1, tid, pid = unchecked((uint)r.FaultingProcess.Id),
                        relative_ns = r.Timestamp.RelativeTimestamp.Nanoseconds,
                        counter_qpc = TraceProcessorPool.Tick(r.Timestamp), io_100ns = r.IODuration.Ticks,
                        read_offset = r.FileOffset.Value, read_bytes = r.Size.Bytes
                    });
                }
            }
            return new {
                schema = "kn.hard_fault_rows.v1", source_sha256 = pin, source_bytes = length,
                qpc_hz = hz, lost_buffers = meta.LostBufferCount, lost_events = meta.LostEventCount,
                reference_qpc = clock.IsPartial ? (long?)null : clock.ReferenceValue.RawValue,
                reference_ns = clock.IsPartial ? (long?)null : clock.GetRelativeTimestamp(clock.ReferenceValue).Nanoseconds,
                loaded_processing_modules = TraceProcessorModules.Loaded(toolkit, new[] {
                    typeof(TraceProcessor).Assembly, typeof(IHardFault).Assembly, typeof(IThread).Assembly }),
                requested_tids = new[] { left, right }, fault_table_count = rows.Count, reason, selected_faults = selected
            };
        }
    }
}
