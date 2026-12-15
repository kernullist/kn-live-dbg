using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Win32.SafeHandles;

namespace KnLiveDbg.ManagedSamples;

// Only live JIT sessions of our own blocked child supply ranges.
// No caller, saved recording or pipe command can supply an address to read.
sealed class CodeWindow
{
    [StructLayout(LayoutKind.Sequential)]
    struct MemoryInfo
    {
        public ulong Base, Allocation;
        public uint InitialProtect;
        public ushort Partition;
        public ulong Size;
        public uint State, Protect, Type;
    }

    [DllImport("kernel32.dll")]
    static extern nuint VirtualQueryEx(SafeProcessHandle process, ulong address, out MemoryInfo info, nuint length);

    [DllImport("kernel32.dll")]
    static extern bool ReadProcessMemory(SafeProcessHandle process, ulong address, [Out] byte[] bytes,
                                         nuint length, out nuint read);

    readonly Process child;
    readonly ulong address;
    readonly int length;
    readonly object preparation;
    readonly List<object> reads = new();

    internal CodeWindow(Process target, int tid, byte[] trace, long[] ready, int token)
    {
        child = target;
        using var input = new MemoryStream(trace, false);
        using var source = new EventPipeEventSource(input);
        int records = 0, count = 0, size = 0;
        ulong origin = 0;
        long loaded = 0;
        source.Dynamic.All += _ => { };
        source.Clr.MethodLoadVerbose += m =>
        {
            if (m.MethodNamespace != typeof(Target).FullName || m.MethodName != nameof(Target.ComputeSample)) return;
            if (++count != 1 || m.MethodToken != token || m.ProcessID != child.Id || m.ThreadID != tid ||
                ready[2] <= 0 || m.MethodID != ready[2] || m.ReJITID != 0 || m.ClrInstanceID == 0)
                throw new InvalidDataException();
            loaded = Program.Tick(m);
            origin = m.MethodStartAddress;
            size = checked((int)m.MethodSize);
        };
        source.AllEvents += e =>
        {
            if (++records > 32768 || e.ProcessID != child.Id) throw new InvalidDataException();
        };
        if (!source.Process() || source.PointerSize != 8 || source.EventsLost != 0 || count != 1 ||
            ready[0] > loaded || loaded > ready[1] || size is < 1 or > 1024 ||
            origin < 65536 || origin >= (1UL << 47) - (ulong)size) throw new InvalidDataException();
        address = origin;
        length = size;
        preparation = new { jit_trace_sha256 = Convert.ToHexStringLower(SHA256.HashData(trace)),
            records, begin_qpc = ready[0], ready_qpc = ready[1], method_id = ready[2],
            token, load_qpc = loaded, start_address = address, size = length };
    }

    static MemoryInfo Query(Process child, ulong address, int length)
    {
        nuint size = (nuint)Marshal.SizeOf<MemoryInfo>();
        if (VirtualQueryEx(child.SafeHandle, address, out var info, size) != size ||
            info.State != 0x1000 || info.Type is not (0x20000 or 0x40000) ||
            info.Protect is not (0x20 or 0x40 or 0x80) ||
            info.Allocation == 0 || info.Allocation > info.Base || info.Base > address ||
            checked(info.Base + info.Size) < address + (ulong)length)
            throw new InvalidDataException();
        return info;
    }

    // Query only the body observed earlier in this same child. Do not read
    // any bytes once its context has been released.
    internal static object AfterRelease(Process child, ulong address)
    {
        long begin = Stopwatch.GetTimestamp();
        nuint size = (nuint)Marshal.SizeOf<MemoryInfo>();
        if (VirtualQueryEx(child.SafeHandle, address, out var info, size) != size)
            throw new IOException();
        long end = Stopwatch.GetTimestamp();
        return new { begin_qpc = begin, end_qpc = end, region = info.Base, region_size = info.Size, state = info.State };
    }

    internal void Observe() => reads.Add(Read(child, address, length));

    internal static object Read(Process child, ulong address, int length)
    {
        if (length is < 1 or > 1024 || address < 65536 || address >= (1UL << 47) - (ulong)length)
            throw new InvalidDataException();
        long begin = Stopwatch.GetTimestamp();
        var info = Query(child, address, length);
        var bytes = new byte[length];
        if (!ReadProcessMemory(child.SafeHandle, address, bytes, (nuint)length, out var copied) ||
            copied != (nuint)length || !Query(child, address, length).Equals(info)) throw new IOException();
        long end = Stopwatch.GetTimestamp();
        return new { begin_qpc = begin, end_qpc = end, allocation = info.Allocation,
            initial_protect = info.InitialProtect, region = info.Base, region_size = info.Size,
            state = info.State, protect = info.Protect, type = info.Type,
            jit_code_hex = Convert.ToHexStringLower(bytes),
            jit_code_sha256 = Convert.ToHexStringLower(SHA256.HashData(bytes)) };
    }

    internal object Report(long challenge, long tid, long processCreated, long threadCreated) => new
    {
        challenge, collector_pid = Environment.ProcessId, target_pid = child.Id, target_tid = tid,
        process_created = processCreated, thread_created = threadCreated, preparation, reads
    };
}
