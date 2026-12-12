using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Cpu;

// The CPU table can lack raw QPC. Preserve the independent PerfInfo payload and header times.
internal sealed class InterruptRows
{
    private static readonly Guid PerfInfo = new Guid("ce1dbfb4-137e-4da6-87b0-3f59aa102cbc");
    private const int Limit = 2048;
    private readonly int after;
    private readonly List<object> records = new List<object>();
    private int seen, threaded, unsupported;

    private InterruptRows(int cursor) { after = cursor; }

    private void Read(EventContext context)
    {
        var e = context.Event;
        if (e.ProviderId != PerfInfo) return;
        int code = e.Id;
        if (code == 66) { ++threaded; return; }
        if (code != 50 && code != 67 && code != 68 && code != 69 && code != 95) return;
        ++seen;
        var stamp = e.Timestamp;
        var data = e.Data;
        int size = code == 50 ? 24 : code == 67 ? 20 : 16;
        var width = e.Flags & (TraceEventHeaderFlags.Has32BitHeader | TraceEventHeaderFlags.Has64BitHeader);
        if (!e.IsClassic || code == 95 || e.Version != 2 || width != TraceEventHeaderFlags.Has64BitHeader ||
            data.Length != size || (e.Flags & TraceEventHeaderFlags.ProcessorIndex) == 0 ||
            e.Processor < 0 || e.Processor > UInt16.MaxValue || !stamp.HasValue ||
            stamp.IsPartial || stamp.Context.ClockType != TraceClockType.PerformanceCounter)
        {
            ++unsupported;
            return;
        }
        if (seen <= after || seen > after + Limit) return;
        records.Add(new {
            interrupt_record = seen, code, version = e.Version, payload_bytes = size,
            cpu = e.Processor, logger_id = e.LoggerId,
            initial_qpc = BitConverter.ToInt64(data.Slice(0, 8).ToArray(), 0),
            stop_qpc = stamp.Value.RawValue, stop_ns = stamp.RelativeTimestamp.Nanoseconds
        });
    }

    private static long Relative(TraceTimestamp stamp)
    {
        if (!stamp.HasValue || stamp.Context.ClockType != TraceClockType.PerformanceCounter)
            throw new InvalidDataException("Missing interrupt time");
        return stamp.RelativeTimestamp.Nanoseconds;
    }

    private object Page(string path, long length, string pin)
    {
        string kit = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "wpt");
        var settings = new TraceProcessorSettings { ToolkitPath = kit, CatalogPath = Path.Combine(kit, "Catalog"),
            AllowLostEvents = false, AllowTimeInversion = false };
        using (var trace = TraceProcessor.Create(path, settings))
        {
            var meta = trace.UseMetadata();
            var clock = trace.UseTraceTimestampContext();
            var table = trace.UseInterruptHandlingData();
            trace.Use(new[] { PerfInfo }, Read);
            trace.Process();
            var data = table.Result;
            long hz = checked((long)meta.PerformanceCounterFrequency.Hertz);
            var rows = new List<object>();
            int count = 0;
            string reason = null;
            if (meta.LostEventCount != 0 || meta.LostBufferCount != 0) reason = "trace_loss";
            else if (hz <= 0 || meta.ClockType != TraceClockType.PerformanceCounter || clock.IsPartial ||
                     clock.ClockType != TraceClockType.PerformanceCounter) reason = "clock_unqualified";
            else if (unsupported > 0) reason = "unsupported_interrupt_format";
            else if (data.Activity.Count != seen) reason = "interrupt_count_mismatch";
            else if (data.DeferredProcedureCalls.Count == 0 || data.InterruptServiceRoutines.Count == 0)
                reason = "interrupt_family_unobserved";
            else
            {
                for (int i = after; i < Math.Min(after + Limit, seen); ++i)
                {
                    var a = data.Activity[i];
                    var e = a.Interval;
                    if (a.Fragments == null || a.Fragments.Count < 1) { reason = "missing_interrupt_fragments"; break; }
                    if (a.Fragments.Count > 2 * Limit - count) { reason = "interrupt_fragment_limit"; break; }
                    var fragments = new List<long[]>();
                    foreach (var part in a.Fragments)
                    {
                        fragments.Add(new[] { Relative(part.StartTime), Relative(part.StopTime) });
                    }
                    count += fragments.Count;
                    rows.Add(new {
                        interrupt_activity_row = i + 1, cpu = e.Processor, kind = e.Type.ToString(),
                        start_ns = Relative(e.StartTime), stop_ns = Relative(e.StopTime), exclusive_ns = fragments
                    });
                }
            }
            var loaded = Array.FindAll(AppDomain.CurrentDomain.GetAssemblies(), assembly =>
                !assembly.IsDynamic && File.Exists(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, assembly.GetName().Name + ".dll")));
            return new {
                schema = "kn.interrupt_rows.v1", source_sha256 = pin, source_bytes = length,
                qpc_hz = hz, lost_buffers = meta.LostBufferCount, lost_events = meta.LostEventCount,
                reference_qpc = clock.IsPartial ? (long?)null : clock.ReferenceValue.RawValue,
                reference_ns = clock.IsPartial ? (long?)null : clock.GetRelativeTimestamp(clock.ReferenceValue).Nanoseconds,
                loaded_processing_modules = TraceProcessorModules.Loaded(kit, loaded),
                provider = PerfInfo, cpu_field = "processor_index", interrupt_record_count = seen,
                threaded_dpc_records = threaded, unsupported_count = unsupported,
                activity_count = data.Activity.Count, dpc_rows = data.DeferredProcedureCalls.Count,
                isr_rows = data.InterruptServiceRoutines.Count, after, limit = Limit, reason, records, rows
            };
        }
    }

    internal static int Run(string[] args)
    {
        int cursor;
        if (args.Length != 4 || !Int32.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out cursor) ||
            cursor < 0 || cursor >= 32 * Limit || cursor % Limit != 0) return 2;
        using (var source = new FileStream(args[0], FileMode.Open, FileAccess.Read, FileShare.Read))
        using (var sha = SHA256.Create())
        {
            if (source.Length < 1 || source.Length > 512L * 1024 * 1024) return 2;
            string pin = BitConverter.ToString(sha.ComputeHash(source)).Replace("-", "").ToLowerInvariant();
            if (pin != args[2]) return 2;
            var page = new InterruptRows(cursor).Page(args[0], source.Length, pin);
            Console.WriteLine(new JavaScriptSerializer { MaxJsonLength = 1024 * 1024 - 2 }.Serialize(page));
            return 0;
        }
    }
}
