using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Memory;

// Keep raw counter timestamps independently of the SDK table's relative timestamps.
internal sealed class SystemMemory
{
    private static readonly Guid Manifest = new Guid("d1d93ef7-e1f2-4f45-9943-03d245fe6c00");
    private static readonly Guid Classic = new Guid("3d6fa8d3-fe05-11d0-9dda-00c04fd7ba7c");
    private const int Limit = 512;
    private readonly List<object> records = new List<object>();
    private int seen, unsupported;

    private void Read(EventContext context)
    {
        var e = context.Event;
        bool manifest = e.ProviderId == Manifest && e.Id == 1;
        if (!manifest && !(e.ProviderId == Classic && e.Id == 112)) return;
        ++seen;
        if (seen > Limit) return;
        var data = e.Data;
        long? tick = TraceProcessorPool.Tick(e.Timestamp);
        var width = e.Flags & (TraceEventHeaderFlags.Has32BitHeader | TraceEventHeaderFlags.Has64BitHeader);
        if (width != TraceEventHeaderFlags.Has64BitHeader || !tick.HasValue || tick.Value <= 0 ||
            (manifest ? e.IsClassic || e.Version != 1 || data.Length != 209 || data[0] != 8
                      : !e.IsClassic || e.Version != 3 || data.Length != 208))
        {
            ++unsupported;
            return;
        }
        records.Add(new {
            memory_record = seen, provider = e.ProviderId, code = e.Id, version = e.Version,
            logger_id = e.LoggerId, raw_qpc = tick.Value, relative_ns = e.Timestamp.RelativeTimestamp.Nanoseconds,
            page_counts = Convert.ToBase64String(data.ToArray())
        });
    }

    private object Analyze(string path, string pin, long size)
    {
        string toolkit = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "wpt");
        var settings = new TraceProcessorSettings { ToolkitPath = toolkit, CatalogPath = Path.Combine(toolkit, "Catalog"),
            AllowLostEvents = true, AllowTimeInversion = false };
        using (var trace = TraceProcessor.Create(path, settings))
        {
            var meta = trace.UseMetadata();
            var clock = trace.UseTraceTimestampContext();
            var table = trace.UseMemoryUtilizationData();
            trace.Use(new[] { Manifest, Classic }, Read);
            trace.Process();
            var rows = table.Result.Snapshots;
            long hz = checked((long)meta.PerformanceCounterFrequency.Hertz);
            string reason = null;
            if (meta.LostBufferCount != 0 || meta.LostEventCount != 0) reason = "trace_loss";
            else if (hz <= 0 || meta.ClockType != TraceClockType.PerformanceCounter || clock.IsPartial ||
                     clock.ClockType != TraceClockType.PerformanceCounter) reason = "clock_unqualified";
            else if (seen > Limit || rows.Count > Limit) reason = "memory_table_limit";
            else if (unsupported != 0) reason = "unsupported_memory_record";
            else if (seen == 0 || rows.Count == 0) reason = "memory_samples_unavailable";
            else if (rows.Count != seen) reason = "memory_row_count_mismatch";
            var projected = new List<object>();
            if (reason == null)
            {
                foreach (var r in rows)
                {
                    if (!r.Timestamp.HasValue || r.Timestamp.Context.ClockType != TraceClockType.PerformanceCounter)
                    {
                        reason = "memory_timestamp_unavailable";
                        break;
                    }
                    projected.Add(new {
                        snapshot_row = projected.Count + 1, relative_ns = r.Timestamp.RelativeTimestamp.Nanoseconds,
                        counter_qpc = TraceProcessorPool.Tick(r.Timestamp),
                        zero_bytes = r.ZeroListSize.Bytes, free_bytes = r.FreeListSize.Bytes,
                        standby_bytes = r.StandbyListSize.Bytes, modified_bytes = r.ModifiedListSize.Bytes,
                        modified_no_write_bytes = r.ModifiedNoWriteListSize.Bytes, bad_bytes = r.BadListSize.Bytes,
                        commit_bytes = r.CommitSize.Bytes
                    });
                }
            }
            return new {
                schema = "kn.system_memory_rows.v1", source_sha256 = pin, source_bytes = size,
                qpc_hz = hz, lost_buffers = meta.LostBufferCount, lost_events = meta.LostEventCount,
                reference_qpc = clock.IsPartial ? (long?)null : clock.ReferenceValue.RawValue,
                reference_ns = clock.IsPartial ? (long?)null : clock.GetRelativeTimestamp(clock.ReferenceValue).Nanoseconds,
                memory_record_count = seen, snapshot_count = rows.Count, unsupported_count = unsupported,
                loaded_processing_modules = TraceProcessorModules.Loaded(toolkit, new[] {
                    typeof(TraceProcessor).Assembly, typeof(IMemoryUtilizationSnapshot).Assembly }),
                reason, records, snapshots = projected
            };
        }
    }

    internal static int Run(string path, string expected, uint left = 0, uint right = 0)
    {
        using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        using (var sha = SHA256.Create())
        {
            if (file.Length < 1 || file.Length > 512L * 1024 * 1024) return 2;
            string pin = BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "").ToLowerInvariant();
            if (pin != expected) return 2;
            var data = left == 0 ? new SystemMemory().Analyze(path, pin, file.Length)
                                 : HardFaultRows.Analyze(path, pin, file.Length, left, right);
            Console.WriteLine(new JavaScriptSerializer { MaxJsonLength = 1024 * 1024 }.Serialize(data));
            return 0;
        }
    }
}
