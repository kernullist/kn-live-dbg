#nullable enable
using System;
using System.Diagnostics;
using System.Diagnostics.Tracing;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading.Tasks;

// The only address source is the runtime of this process. A saved marker
// or command-line value cannot nominate a region to read.
internal sealed class ArithmeticCode : EventListener
{
    private sealed record Load(long Thread, ulong Method, ulong Module, ulong Start,
        uint Size, uint Flags, ushort Instance, long Received);

    private readonly string prefix;
    private readonly TaskCompletionSource<Load>[] loads = new TaskCompletionSource<Load>[6];
    private EventSource runtime;
    private volatile bool duplicate;

    internal ArithmeticCode(string prefix, Guid provider)
    {
        this.prefix = prefix;
        for (int i = 0; i < loads.Length; ++i) loads[i] = new();
        foreach (var source in EventSource.GetSources())
        {
            if (source.GetType().Assembly != typeof(object).Assembly || source.Guid != provider ||
                source.Name != "Microsoft-Windows-DotNETRuntime") continue;
            runtime = source;
            EnableEvents(source, EventLevel.Verbose, (EventKeywords)0x10);
            return;
        }
        throw new InvalidOperationException("CLR event source unavailable");
    }

    protected override void OnEventWritten(EventWrittenEventArgs e)
    {
        if (e.EventSource != runtime || e.EventId != 143 || e.PayloadNames == null || e.Payload == null) return;
        object? Field(string name)
        {
            int i = e.PayloadNames.IndexOf(name);
            return i < 0 || i >= e.Payload.Count ? null : e.Payload[i];
        }
        if (Field("MethodName") is not string name || name.Length != prefix.Length + 1 ||
            !name.StartsWith(prefix, StringComparison.Ordinal) || name[^1] is < '1' or > '6' ||
            Field("MethodNamespace") is not "dynamicClass" || Field("MethodToken") is not 0u ||
            Field("ReJITID") is not (null or 0ul) || Field("MethodID") is not ulong method ||
            Field("ModuleID") is not ulong module || Field("MethodStartAddress") is not ulong start ||
            Field("MethodSize") is not uint size || Field("MethodFlags") is not uint flags ||
            Field("ClrInstanceID") is not ushort instance) return;
        var load = new Load(e.OSThreadId, method, module, start, size, flags, instance, Stopwatch.GetTimestamp());
        if (!loads[name[^1] - '1'].TrySetResult(load)) duplicate = true;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryInfo
    {
        public ulong Base, Allocation;
        public uint InitialProtect;
        public ushort Partition;
        public ulong Size;
        public uint State, Protect, Type;
    }

    [DllImport("kernel32.dll")]
    private static extern nuint VirtualQuery(ulong address, out MemoryInfo info, nuint length);

    [DllImport("kernel32.dll")]
    private static extern bool ReadProcessMemory(IntPtr process, ulong address, [Out] byte[] bytes,
        nuint length, out nuint copied);

    private static MemoryInfo Query(Load load)
    {
        nuint length = (nuint)Marshal.SizeOf<MemoryInfo>();
        if (VirtualQuery(load.Start, out var info, length) != length ||
            info.State != 0x1000 || info.Type is not (0x20000 or 0x40000) ||
            info.InitialProtect is not (1 or 2 or 4 or 8 or 0x10 or 0x20 or 0x40 or 0x80) ||
            info.Protect is not (0x20 or 0x40 or 0x80) ||
            info.Allocation < 65536 || info.Allocation > info.Base || info.Base > load.Start ||
            ((info.Allocation | info.Base | info.Size) & 4095) != 0 ||
            checked(info.Base + info.Size) > (1ul << 47) ||
            checked(info.Base + info.Size) < load.Start + load.Size) throw new InvalidDataException();
        return info;
    }

    internal void Observe(ArithmeticMarkers windows, int serial, uint tid, int phase)
    {
        // The caller holds the compiled delegate through both observations.
        var task = loads[serial - 1].Task;
        if (!task.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException("No arithmetic JIT notification");
        var load = task.Result;
        if (duplicate || load.Thread != tid || load.Method == 0 || load.Module == 0 || load.Instance == 0 ||
            (load.Flags & 9) != 9 || load.Size is < 1 or > 1024 ||
            load.Start < 65536 || load.Start > (1ul << 47) - load.Size) throw new InvalidDataException();

        var bytes = new byte[load.Size];
        long begin = Stopwatch.GetTimestamp();
        var info = Query(load);
        if (!ReadProcessMemory(new IntPtr(-1), load.Start, bytes, load.Size, out var copied) ||
            copied != load.Size || !Query(load).Equals(info)) throw new IOException("Arithmetic code read failed");
        long end = Stopwatch.GetTimestamp();
        byte[] digest = SHA256.HashData(bytes);
        windows.WriteCode(serial, tid, phase, writer =>
        {
            writer.Write(load.Method);
            writer.Write(load.Module);
            writer.Write(load.Start);
            writer.Write(load.Size);
            writer.Write(load.Flags);
            writer.Write((uint)load.Instance);
            writer.Write(load.Received);
            writer.Write(begin);
            writer.Write(end);
            writer.Write(info.Allocation);
            writer.Write(info.Base);
            writer.Write(info.Size);
            writer.Write(info.InitialProtect);
            writer.Write(info.State);
            writer.Write(info.Protect);
            writer.Write(info.Type);
            writer.Write(digest);
        });
    }
}
