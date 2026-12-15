using Microsoft.Diagnostics.NETCore.Client;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Win32.SafeHandles;
using System.Diagnostics;
using System.Security.Cryptography;

namespace KnLiveDbg.ManagedSamples;

static partial class Program
{
    // Each session covers one release of the target. Drain it while the target
    // is waiting. A later JIT load may coexist with every earlier body.
    static (long, long[], long, object, byte[]) TrackVersions(DiagnosticsClient client, EventPipeProvider provider,
        Process child, SafeWaitHandle thread, (long Process, long Thread, long ThreadExit, long ProcessExit) before,
        long tid, long challenge, string supervisor)
    {
        int token = Token(nameof(Target.ComputeVersion));
        var bodies = new SortedDictionary<long, JitLoad>();
        var rounds = new List<object>();
        using var bundle = new MemoryStream();
        using var writer = new BinaryWriter(bundle);
        writer.Write("KJV1"u8);
        long release = 0, finished = 0;
        long[] ready = [], limits = [];
        for (int slot = 0; slot < 5; slot++)
        {
            phase = "version_session";
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            using var session = client.StartEventPipeSessionAsync(provider, false, 8, timeout.Token)
                                      .GetAwaiter().GetResult();
            var copy = Collect(session.EventStream);
            try
            {
                phase = "version_work";
                if (Native.Times(child, thread, false) != before) throw new IOException();
                if (slot == 0)
                {
                    child.StandardInput.WriteLine("versions");
                    ready = ReadReply(child, 3);
                }
                else
                {
                    if (slot == 1)
                    {
                        release = Stopwatch.GetTimestamp();
                        child.StandardInput.WriteLine($"{challenge} {supervisor}");
                    }
                    else child.StandardInput.WriteLine($"continue {slot - 1}");
                    if (slot == 4)
                    {
                        limits = ReadReply(child, 4);
                        finished = Stopwatch.GetTimestamp();
                    }
                    else if (ReadReply(child, 1)[0] != slot) throw new InvalidDataException();
                }
            }
            finally
            {
                session.Stop();
            }
            phase = "version_drain";
            byte[] trace = copy.WaitAsync(TimeSpan.FromSeconds(20)).GetAwaiter().GetResult();
            writer.Write(trace.Length);
            writer.Write(trace);
            phase = "version_loads";
            var loads = new List<JitLoad>();
            using var input = new MemoryStream(trace, false);
            using var source = new EventPipeEventSource(input);
            int records = 0;
            source.Dynamic.All += _ => { };
            source.Clr.MethodLoadVerbose += m =>
            {
                if (m.MethodNamespace != typeof(Target).FullName || m.MethodName != nameof(Target.ComputeVersion)) return;
                var load = Load(m);
                if (load.token != token || m.ProcessID != child.Id || ready[2] <= 0 || load.method_id != ready[2] ||
                    load.module_id <= 0 || load.instance <= 0 || load.rejit_id < 0 || load.tid <= 0 ||
                    load.size is < 1 or > 1024 || load.start_address < 65536 ||
                    load.start_address >= (1UL << 47) - (ulong)load.size ||
                    bodies.Count >= 8 || !bodies.TryAdd(load.rejit_id, load)) throw new InvalidDataException();
                loads.Add(load);
            };
            source.AllEvents += e =>
            {
                if (++records > 32768 || e.ProcessID != child.Id) throw new InvalidDataException();
            };
            if (!source.Process() || source.PointerSize != 8 || !bodies.TryGetValue(0, out var first) ||
                first.tid != tid || first.tick < ready[0] || first.tick > ready[1] ||
                loads.Any(m => m.module_id != first.module_id || m.instance != first.instance) ||
                Native.Times(child, thread, false) != before) throw new InvalidDataException();
            phase = "version_reads";
            var reads = bodies.Values.Select(m => new {
                m.rejit_id, m.start_address, m.size, observation = CodeWindow.Read(child, m.start_address, m.size)
            }).ToArray();
            rounds.Add(new { slot, trace_sha256 = Convert.ToHexStringLower(SHA256.HashData(trace)),
                records, events_lost = source.EventsLost, loads, reads });
        }
        var window = new { challenge, collector_pid = Environment.ProcessId, target_pid = child.Id, target_tid = tid,
            process_created = before.Process, thread_created = before.Thread,
            begin_qpc = ready[0], ready_qpc = ready[1], method_id = ready[2], token, rounds };
        return (release, limits, finished, window, bundle.ToArray());
    }
}
