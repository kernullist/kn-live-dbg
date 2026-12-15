using System.Buffers.Binary;
using System.Diagnostics;
using System.Diagnostics.Tracing;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Diagnostics.NETCore.Client;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Etlx;
using Microsoft.Diagnostics.Tracing.Parsers.Clr;

namespace KnLiveDbg.ManagedSamples;

static partial class Program
{
    const string Profiler = "Microsoft-DotNETCore-SampleProfiler";
    const string Markers = "KnLiveDbg-ManagedSample";
    const int MaxTrace = 4 << 20;
    static readonly JsonSerializerOptions Wire = new() {
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
    };
    static string phase = "startup";
    static int Token(string method) => typeof(Target).GetMethod(method,
        BindingFlags.NonPublic | BindingFlags.Static)!.MetadataToken;

    sealed record JitLoad(long tick, int tid, long method_id, long module_id, int token,
        ulong start_address, int size, long rejit_id, int instance);

    static JitLoad Load(MethodLoadUnloadVerboseTraceData m) =>
        new(Tick(m), m.ThreadID, m.MethodID, m.ModuleID, m.MethodToken, m.MethodStartAddress,
            checked((int)m.MethodSize), m.ReJITID, m.ClrInstanceID);

    // Marker windows and process observations share the Windows QPC domain.
    // A relative millisecond conversion would lose the original coordinates.
#pragma warning disable CS0618
    internal static long Tick(TraceEvent e) => e.TimeStampQPC;
#pragma warning restore CS0618

    static object Decode(byte[] bytes, int pid, string? expectedWindow, string? supervisor, string method, Mode mode)
    {
        using var input = new MemoryStream(bytes, false);
        using var source = new EventPipeEventSource(input);
        var stamps = new List<long>();
        var samples = new List<(long tick, int tid, int kind)>();
        var methods = new List<object>();
        int records = 0;
        bool arithmetic = mode == Mode.Arithmetic;
        bool generations = mode is Mode.Reuse or Mode.Unload or Mode.Arithmetic;
        int token = generations ? 0 : Token(method);
        var loader = generations ? ObserveLoader(source) : null;
        var expressions = mode == Mode.Unload || arithmetic ? ObserveExpressions(source, arithmetic) : null;
        bool seenWindow = false;
        bool seenSupervisor = false;
        int checkpoints = 0;
        int expectedCheckpoints = arithmetic ? Target.ArithmeticCount * 6 :
            generations ? Target.Generations * 6 : method == nameof(Target.ComputeVersion) ? 6 : 4;
        source.Dynamic.All += _ => { }; // Register metadata for EventSource and the sampling provider.
        source.Clr.MethodLoadVerbose += m =>
        {
            if (mode == Mode.Reuse && m.MethodNamespace == Target.BodyType)
            {
                if (m.MethodName is not ("First" or "Second")) throw new InvalidDataException();
                methods.Add(Load(m));
            }
            else if (!generations && m.MethodNamespace == typeof(Target).FullName && m.MethodName == method)
            {
                if (m.MethodToken != token) throw new InvalidDataException();
                methods.Add(Load(m));
            }
        };
        source.AllEvents += e =>
        {
            if (++records > 32768 || e.ProcessID != pid) throw new InvalidDataException();
            if (e.ProviderName == Profiler)
            {
                if ((int)e.ID != 0 || e.EventDataLength != 4) throw new InvalidDataException();
                samples.Add((Tick(e), e.ThreadID, BinaryPrimitives.ReadInt32LittleEndian(e.EventData())));
            }
            if (e.ProviderName == Markers)
            {
                if ((int)e.ID == 4)
                {
                    if (supervisor == null || seenSupervisor || stamps.Count != 0 ||
                        e.EventName != "Supervisor" || e.EventDataLength != 130 ||
                        (string)e.PayloadValue(0) != supervisor) throw new InvalidDataException();
                    seenSupervisor = true;
                    return;
                }
                if ((int)e.ID == 3)
                {
                    if (expectedWindow == null || ++checkpoints > expectedCheckpoints || e.EventName != "Checkpoint" ||
                        e.EventDataLength != 24 || (long)e.PayloadValue(0) != checkpoints)
                        throw new InvalidDataException();
                    return;
                }
                if ((int)e.ID == 2)
                {
                    if (expectedWindow == null || seenWindow || e.EventName != "CodeWindow" ||
                        e.EventDataLength != 130 || (string)e.PayloadValue(0) != expectedWindow)
                        throw new InvalidDataException();
                    seenWindow = true;
                    return;
                }
                if ((int)e.ID != 1 || e.EventDataLength != 24 || e.EventName != "Stamp") throw new InvalidDataException();
                stamps.Add(Tick(e));
            }
        };
        if (!source.Process() || source.PointerSize != 8 || seenWindow != (expectedWindow != null) ||
            checkpoints != (seenWindow ? expectedCheckpoints : 0) || seenSupervisor != (supervisor != null))
            throw new InvalidDataException();
        string stackDigest = ReadStacks(bytes, pid, samples);
        return new { records, events_lost = source.EventsLost, markers = stamps, methods = (object?)expressions ?? methods,
            sample_count = samples.Count, sample_stacks_sha256 = stackDigest, loader };
    }

    // TraceEvent resolves stack references through its ETLX index. Only
    // the just-recorded private session reaches this conversion. Replay
    // consumes the original NetTrace directly with a separate decoder.
    static string ReadStacks(byte[] bytes, int pid, List<(long tick, int tid, int kind)> samples)
    {
        string path = Path.Combine(Environment.CurrentDirectory, Guid.NewGuid().ToString("N") + ".nettrace");
        string index = Path.ChangeExtension(path, ".etlx");
        using var input = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            input.Write(bytes);
            input.Dispose();
            TraceLog.CreateFromEventPipeDataFile(path, index, new TraceLogOptions { KeepAllEvents = true });
            using var log = new TraceLog(index);
            var stacks = new List<(long Tick, int Tid, int Kind, ulong Leaf)>();
            foreach (TraceEvent e in log.Events)
            {
                if (e.ProviderName != Profiler) continue;
                if (e.ProcessID != pid || e.EventDataLength != 4) throw new InvalidDataException();
                var top = e.CallStack();
                stacks.Add((Tick(e), e.ThreadID, BinaryPrimitives.ReadInt32LittleEndian(e.EventData()),
                    top == null ? 0 : top.CodeAddress.Address));
            }
            stacks.Sort();
            samples.Sort();
            if (stacks.Count != samples.Count) throw new InvalidDataException();
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            Span<byte> row = stackalloc byte[24];
            for (int i = 0; i < stacks.Count; ++i)
            {
                var (tick, tid, kind, leaf) = stacks[i];
                if ((tick, tid, kind) != samples[i]) throw new InvalidDataException();
                BinaryPrimitives.WriteInt64LittleEndian(row, tick);
                BinaryPrimitives.WriteInt32LittleEndian(row[8..], tid);
                BinaryPrimitives.WriteInt32LittleEndian(row[12..], kind);
                BinaryPrimitives.WriteUInt64LittleEndian(row[16..], leaf);
                hash.AppendData(row);
            }
            return Convert.ToHexStringLower(hash.GetHashAndReset());
        }
        finally
        {
            input.Dispose();
            File.Delete(path);
            File.Delete(index);
        }
    }

    static async Task<byte[]> Collect(Stream source)
    {
        using var stream = new MemoryStream();
        byte[] buffer = new byte[65536];
        int size;
        while ((size = await source.ReadAsync(buffer)) != 0)
        {
            if (stream.Length + size > MaxTrace) throw new InvalidDataException();
            stream.Write(buffer, 0, size);
        }
        return stream.ToArray();
    }

    static long[] ReadReply(Process target, int count)
    {
        var line = target.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20)).GetAwaiter().GetResult();
        if (line is null || line.Length > 256) throw new IOException();
        var values = line.Split(' ').Select(long.Parse).ToArray();
        if (values.Length != count) throw new InvalidDataException();
        return values;
    }

    static string WaitForSupervisor(Process child, SafeHandle thread, uint tid)
    {
        // Handle values are meaningful only in this collector. The parent
        // duplicates them while the target is waiting for its first command.
        byte[] ticket = RandomNumberGenerator.GetBytes(16);
        using (var pipe = new BinaryWriter(Console.OpenStandardOutput()))
        {
            pipe.Write("KMS1"u8);
            pipe.Write(child.Id);
            pipe.Write(tid);
            pipe.Write(child.SafeHandle.DangerousGetHandle().ToInt64());
            pipe.Write(thread.DangerousGetHandle().ToInt64());
            pipe.Write(ticket);
        }
        string? reply = Task.Run(Console.ReadLine).WaitAsync(TimeSpan.FromSeconds(12)).GetAwaiter().GetResult();
        if (reply is not { Length: 96 } || !reply.All(char.IsAsciiHexDigitLower) ||
            !reply.StartsWith(Convert.ToHexStringLower(ticket), StringComparison.Ordinal) ||
            reply[32..].All(c => c == '0')) throw new InvalidDataException();
        return reply[32..];
    }

    static (long, long[], long, object?, byte[]?) TrackSingle(DiagnosticsClient client, EventPipeProvider provider,
        Process child, Microsoft.Win32.SafeHandles.SafeWaitHandle thread,
        (long Process, long Thread, long ThreadExit, long ProcessExit) before,
        long tid, long challenge, string? supervisor, bool verifyCode, CancellationToken startup)
    {
        long release, finished;
        long[] limits;
        object? codeWindow = null;
        byte[]? jitTrace = null;
        CodeWindow? window = null;
        if (verifyCode)
        {
            phase = "jit_prepare";
            using var prepare = client.StartEventPipeSessionAsync(provider, false, 8, startup)
                                      .GetAwaiter().GetResult();
            var calibration = Collect(prepare.EventStream);
            child.StandardInput.WriteLine("prepare");
            var ready = ReadReply(child, 3);
            prepare.Stop();
            jitTrace = calibration.WaitAsync(TimeSpan.FromSeconds(20)).GetAwaiter().GetResult();
            phase = "jit_method";
            window = new CodeWindow(child, checked((int)tid), jitTrace, ready, Token(nameof(Target.ComputeSample)));
            phase = "code_begin";
            window.Observe();
        }
        phase = "recording";
        if (Native.Times(child, thread, false) != before) throw new IOException();
        release = Stopwatch.GetTimestamp();
        if (supervisor == null) child.StandardInput.WriteLine(challenge);
        else child.StandardInput.WriteLine($"{challenge} {supervisor}");
        if (window != null)
        {
            phase = "code_checkpoint";
            for (int part = 1; part <= 2; part++)
            {
                if (ReadReply(child, 1)[0] != part || Native.Times(child, thread, false) != before)
                    throw new InvalidDataException();
                window.Observe();
                child.StandardInput.WriteLine($"continue {part}");
            }
        }
        limits = ReadReply(child, 4);
        finished = Stopwatch.GetTimestamp();
        if (window != null)
        {
            phase = "code_end";
            if (Native.Times(child, thread, false) != before) throw new IOException();
            window.Observe();
            codeWindow = window.Report(challenge, tid, before.Process, before.Thread);
        }
        return (release, limits, finished, codeWindow, jitTrace);
    }

    enum Mode { Basic, Code, Versions, Reuse, Unload, Arithmetic }

    static int Capture(Mode mode, bool supervised = false)
    {
        bool versions = mode == Mode.Versions, reuse = mode == Mode.Reuse, verifyCode = mode == Mode.Code;
        bool arithmetic = mode == Mode.Arithmetic, unload = mode == Mode.Unload || arithmetic;
        if ((versions || reuse || unload) && !supervised) throw new InvalidDataException();
        string method = versions ? nameof(Target.ComputeVersion) : nameof(Target.ComputeSample);
        phase = "target_launch";
        long challenge = BitConverter.ToInt64(RandomNumberGenerator.GetBytes(8)) & long.MaxValue;
        if (challenge == 0) throw new InvalidOperationException();
        var info = new ProcessStartInfo(Environment.ProcessPath!, "--workload") {
            RedirectStandardError = true, RedirectStandardInput = true, RedirectStandardOutput = true,
            CreateNoWindow = true, UseShellExecute = false
        };
        long begin = Stopwatch.GetTimestamp();
        using var child = Process.Start(info) ?? throw new IOException();
        try
        {
            phase = "target_identity";
            var errors = child.StandardError.ReadToEndAsync();
            var hello = ReadReply(child, 3);
            using var thread = Native.Bind(child, hello);
            var before = Native.Times(child, thread, false);
            string? supervisor = null;
            if (supervised)
            {
                phase = "supervisor_gate";
                supervisor = WaitForSupervisor(child, thread, checked((uint)hello[1]));
                if (Native.Times(child, thread, false) != before) throw new IOException();
            }
            var providers = new EventPipeProvider[] {
                new(Profiler, EventLevel.Informational, 0),
                new("Microsoft-Windows-DotNETRuntime", EventLevel.Verbose, reuse || unload ? 0x18 : 0x10),
                new(Markers, EventLevel.Informational)
            };
            phase = "session_start";
            var client = new DiagnosticsClient(child.Id);
            long start = Stopwatch.GetTimestamp();
            using var startup = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            using var session = client.StartEventPipeSessionAsync(providers, false, 8, startup.Token).GetAwaiter().GetResult();
            var copy = Collect(session.EventStream);
            long release, finished, stopped;
            long[] limits;
            byte[]? jitTrace = null;
            object? codeWindow = null;
            string? commitment = null;
            try
            {
                (release, limits, finished, codeWindow, jitTrace) = mode switch
                {
                    Mode.Reuse or Mode.Unload or Mode.Arithmetic =>
                        TrackGenerations(client, providers[1], child, thread, before,
                                         hello[1], challenge, supervisor!, unload, arithmetic),
                    Mode.Versions => TrackVersions(client, providers[1], child, thread, before, hello[1], challenge, supervisor!),
                    _ => TrackSingle(client, providers[1], child, thread, before, hello[1], challenge, supervisor,
                                     verifyCode, startup.Token)
                };
                if (codeWindow != null)
                {
                    phase = "code_commitment";
                    commitment = Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(codeWindow, Wire)));
                    child.StandardInput.WriteLine(commitment);
                    if (ReadReply(child, 1)[0] != 1) throw new InvalidDataException();
                }
            }
            finally
            {
                session.Stop();
            }
            phase = "session_drain";
            var bytes = copy.WaitAsync(TimeSpan.FromSeconds(20)).GetAwaiter().GetResult();
            stopped = Stopwatch.GetTimestamp();
            phase = "target_exit";
            child.StandardInput.WriteLine("stop");
            child.StandardInput.Close();
            if (!child.WaitForExit(10000) || !errors.Wait(5000) || errors.Result.Length != 0) throw new IOException();
            var after = Native.Times(child, thread, true);
            if (before.Process != after.Process || before.Thread != after.Thread) throw new IOException();
            long ended = Stopwatch.GetTimestamp();

            phase = "traceevent";
            var decoded = Decode(bytes, child.Id, commitment, supervisor, method, mode);
            var controller = JsonSerializer.SerializeToUtf8Bytes(new {
                schema = arithmetic ? "kn.managed_controller.v6" :
                    unload ? "kn.managed_controller.v5" : reuse ? "kn.managed_controller.v4" : versions ? "kn.managed_controller.v3" :
                    verifyCode ? "kn.managed_controller.v2" : "kn.managed_controller.v1",
                collector_pid = Environment.ProcessId, target_pid = child.Id,
                target_tid = hello[1], process_created = before.Process, thread_created = before.Thread,
                thread_exited = after.ThreadExit, process_exited = after.ProcessExit,
                challenge, qpc_frequency = Stopwatch.Frequency, launch_qpc = begin, session_start_qpc = start,
                release_qpc = release, marker_limits = limits, finished_qpc = finished, stopped_qpc = stopped,
                exit_observed_qpc = ended, runtime = Environment.Version.ToString(), traceevent = decoded,
                nettrace_sha256 = Convert.ToHexStringLower(SHA256.HashData(bytes)), code_window = codeWindow
            }, Wire);
            phase = "transfer";
            using var output = new BinaryWriter(Console.OpenStandardOutput());
            output.Write(arithmetic ? "KNE6"u8 : unload ? "KNE5"u8 : reuse ? "KNE4"u8 :
                         versions ? "KNE3"u8 : verifyCode ? "KNE2"u8 : "KNE1"u8);
            output.Write(bytes.Length);
            output.Write(bytes);
            if (jitTrace != null)
            {
                output.Write(jitTrace.Length);
                output.Write(jitTrace);
            }
            output.Write(controller);
            return 0;
        }
        finally
        {
            if (!child.HasExited)
            {
                try { child.StandardInput.Close(); }
                finally
                {
                    if (!child.WaitForExit(5000))
                    {
                        child.Kill();
                        if (!child.WaitForExit(10000)) throw new IOException();
                    }
                }
            }
        }
    }

    static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            args.Length != 1 || !Native.PrivatePipes()) return 2;
        try
        {
            return args[0] switch { "--collect" => Capture(Mode.Basic), "--collect-code" => Capture(Mode.Code),
                "--collect-supervised" => Capture(Mode.Basic, true), "--collect-code-supervised" => Capture(Mode.Code, true),
                "--collect-versions-supervised" => Capture(Mode.Versions, true),
                "--collect-reuse-supervised" => Capture(Mode.Reuse, true),
                "--collect-unload-supervised" => Capture(Mode.Unload, true),
                "--collect-arithmetic-supervised" => Capture(Mode.Arithmetic, true),
                "--workload" => Target.Execute(), _ => 2 };
        }
        catch (Exception)
        {
            Console.Error.WriteLine(phase);
            return 1;
        }
    }
}
