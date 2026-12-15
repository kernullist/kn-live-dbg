using Microsoft.Diagnostics.NETCore.Client;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers.Clr;
using Microsoft.Win32.SafeHandles;
using System.Diagnostics;
using System.Security.Cryptography;

namespace KnLiveDbg.ManagedSamples;

static partial class Program
{
    sealed record LoaderRow(long tick, int tid, int event_id, long assembly_id, long module_id, long domain_id,
        int instance, int flags, bool owned, string payload_sha256);

    static List<LoaderRow> ObserveLoader(EventPipeEventSource source)
    {
        var rows = new List<LoaderRow>();
        void Add(TraceEvent e, long assembly, long module, long domain, int instance, int flags, bool owned)
        {
            if (rows.Count >= 128) throw new InvalidDataException();
            rows.Add(new(Tick(e), e.ThreadID, (int)e.ID, assembly, module, domain, instance, flags, owned,
                Convert.ToHexStringLower(SHA256.HashData(e.EventData()))));
        }
        void Assembly(AssemblyLoadUnloadTraceData m) => Add(m, m.AssemblyID, 0, m.AppDomainID, m.ClrInstanceID,
            (int)m.AssemblyFlags, m.FullyQualifiedAssemblyName.StartsWith("SampleBodies,", StringComparison.Ordinal));
        void Module(ModuleLoadUnloadTraceData m) => Add(m, m.AssemblyID, m.ModuleID, 0, m.ClrInstanceID,
            (int)m.ModuleFlags, m.ModuleILPath == "SampleBodies");
        source.Clr.LoaderAssemblyLoad += Assembly;
        source.Clr.LoaderAssemblyUnload += Assembly;
        source.Clr.LoaderModuleLoad += Module;
        source.Clr.LoaderModuleUnload += Module;
        source.Clr.LoaderDomainModuleLoad += m => Add(m, m.AssemblyID, m.ModuleID, m.AppDomainID, m.ClrInstanceID,
            (int)m.ModuleFlags, m.ModuleILPath == "SampleBodies");
        return rows;
    }

    // Pair the continuous session with two short sessions per generation.
    // The first supplies the only live address. The second spans retirement.
    static (long, long[], long, object, byte[]) TrackGenerations(DiagnosticsClient client, EventPipeProvider provider,
        Process child, SafeWaitHandle thread, (long Process, long Thread, long ThreadExit, long ProcessExit) before,
        long tid, long challenge, string supervisor, bool unload, bool arithmetic)
    {
        string mode = arithmetic ? "arithmetic" : unload ? "unload" : "reuse";
        int count = arithmetic ? Target.ArithmeticCount : Target.Generations;
        var run = arithmetic ? Target.RunId(challenge, supervisor) : Guid.Empty;
        using var bundle = new MemoryStream();
        using var writer = new BinaryWriter(bundle);
        writer.Write(arithmetic ? "KJA1"u8 : unload ? "KJU1"u8 : "KJR1"u8);
        var generations = new List<object>();

        void CheckLive()
        {
            if (Native.Times(child, thread, false) != before) throw new IOException();
        }

        (object report, JitLoad? body) Record(int index, bool loading, Action work)
        {
            phase = mode + "_session";
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            using var session = client.StartEventPipeSessionAsync(provider, false, 8, timeout.Token)
                                      .GetAwaiter().GetResult();
            var copy = Collect(session.EventStream);
            try
            {
                CheckLive();
                work();
            }
            finally
            {
                session.Stop();
            }
            phase = mode + "_drain";
            byte[] raw = copy.WaitAsync(TimeSpan.FromSeconds(20)).GetAwaiter().GetResult();
            writer.Write(raw.Length);
            writer.Write(raw);
            using var input = new MemoryStream(raw, false);
            using var source = new EventPipeEventSource(input);
            var loader = ObserveLoader(source);
            var methods = unload ? ObserveExpressions(source, arithmetic) : null;
            int records = 0;
            JitLoad? body = null;
            source.Dynamic.All += _ => { };
            source.Clr.MethodLoadVerbose += m =>
            {
                if (unload || m.MethodNamespace != Target.BodyType) return;
                if (!loading || body != null || m.MethodName != Target.BodyName(index) || m.ThreadID != tid ||
                    m.MethodID <= 0 || m.ModuleID <= 0 || m.ClrInstanceID <= 0 || m.ReJITID != 0)
                    throw new InvalidDataException();
                body = Load(m);
            };
            source.AllEvents += e =>
            {
                if (++records > 32768 || e.ProcessID != child.Id) throw new InvalidDataException();
            };
            if (!source.Process() || source.PointerSize != 8) throw new InvalidDataException();
            if (methods != null && loading)
            {
                string name = arithmetic ? $"KnArithmetic_{run:N}_{index + 1}" : Target.ExpressionName(challenge, index);
                body = ExpressionLoad(methods, name, tid);
            }
            if (loading != (body != null)) throw new InvalidDataException();
            CheckLive();
            if (methods != null)
                return (new { trace_sha256 = Convert.ToHexStringLower(SHA256.HashData(raw)), records,
                    events_lost = source.EventsLost, loader, methods }, body);
            return (new { trace_sha256 = Convert.ToHexStringLower(SHA256.HashData(raw)), records,
                events_lost = source.EventsLost, loader, body }, body);
        }

        phase = mode + "_start";
        CheckLive();
        long release = Stopwatch.GetTimestamp();
        child.StandardInput.WriteLine($"{challenge} {supervisor} {mode}");
        if (ReadReply(child, 1)[0] != count) throw new InvalidDataException();
        for (int i = 0; i < count; i++)
        {
            long[] ready = [];
            var entry = Record(i, true, () =>
            {
                phase = mode + "_load";
                child.StandardInput.WriteLine($"load {i}");
                ready = ReadReply(child, unload ? 2 : 3);
            });
            phase = mode + "_read";
            var method = entry.body!;
            if (ready[0] != i || (arithmetic ? ready[1] != (7L * (i + 1) + 9) * 1_000_000 :
                unload ? ready[1] != ExpectedWarmup(i) :
                ready[1] != method.method_id || ready[2] != method.token || method.token != 0x06000001 + i % 2))
                throw new InvalidDataException();
            object Read() => CodeWindow.Read(child, method.start_address, method.size);
            var initial = Read();
            object? final = null;
            long collections = 0;
            var exit = Record(i, false, () =>
            {
                phase = mode + "_run";
                child.StandardInput.WriteLine($"run {i}");
                if (ReadReply(child, 1)[0] != i) throw new InvalidDataException();
                CheckLive();
                final = Read();
                phase = mode + "_unload";
                child.StandardInput.WriteLine($"unload {i}");
                var released = ReadReply(child, 2);
                if (released[0] != i || released[1] is < 3 or > 12) throw new InvalidDataException();
                collections = released[1];
            });
            phase = mode + "_query";
            var retired = CodeWindow.AfterRelease(child, method.start_address);
            if (unload)
                generations.Add(new { index = i, warmup = ready[1], entry = entry.report, initial, final,
                    exit = exit.report, collections, retired });
            else
                generations.Add(new { index = i, name = Target.BodyName(i), method_id = ready[1], token = ready[2],
                    entry = entry.report, initial, final, exit = exit.report, collections, retired });
        }
        child.StandardInput.WriteLine("finish");
        var limits = ReadReply(child, 4);
        long finished = Stopwatch.GetTimestamp();
        CheckLive();
        if (arithmetic)
        {
            phase = "arithmetic_etl";
            using var source = File.OpenRead(Target.ArithmeticTrace);
            if (source.Length is < 1 or > (8 << 20)) throw new InvalidDataException();
            string etlHash = Convert.ToHexStringLower(SHA256.HashData(source));
            return (release, limits, finished, new { challenge, collector_pid = Environment.ProcessId,
                target_pid = child.Id, target_tid = tid, process_created = before.Process, thread_created = before.Thread,
                generations, run_id = run.ToString("N"), arithmetic_etl_sha256 = etlHash }, bundle.ToArray());
        }
        if (unload)
            return (release, limits, finished, new { challenge, collector_pid = Environment.ProcessId,
                target_pid = child.Id, target_tid = tid, process_created = before.Process, thread_created = before.Thread,
                generations }, bundle.ToArray());
        using var resource = typeof(Target).Assembly.GetManifestResourceStream("SampleBodies.dll")!;
        var window = new { challenge, collector_pid = Environment.ProcessId, target_pid = child.Id, target_tid = tid,
            process_created = before.Process, thread_created = before.Thread,
            bodies_sha256 = Convert.ToHexStringLower(SHA256.HashData(resource)), generations };
        return (release, limits, finished, window, bundle.ToArray());
    }
}
