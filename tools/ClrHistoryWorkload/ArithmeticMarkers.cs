using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

// The same provider can deliver a window to the private CLR log and
// to a separately authorized WPR session. No kernel session starts here.
internal sealed class ArithmeticMarkers : IDisposable
{
    internal static readonly Guid Provider = new("53d248c5-3208-41d6-8a54-337d4d361f52");
    private readonly Guid run;
    internal bool WithCode { get; }
    private ulong registration;

    [StructLayout(LayoutKind.Sequential)]
    private struct Descriptor
    {
        public ushort Id;
        public byte Version, Channel, Level, Opcode;
        public ushort Task;
        public ulong Keyword;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Data
    {
        public IntPtr Pointer;
        public uint Size, Reserved;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct Window
    {
        public uint Magic;
        public Guid Run;
        public int Serial, Process;
        public uint Thread;
        public long Begin, End, Frequency, Calls, Result;
    }

    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint EventRegister(ref Guid provider, IntPtr callback, IntPtr context, out ulong handle);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint EventWrite(ulong handle, ref Descriptor descriptor, uint count, ref Data data);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint EventUnregister(ulong handle);

    internal ArithmeticMarkers(Guid session, bool withCode)
    {
        run = session;
        WithCode = withCode;
        var provider = Provider;
        uint status = EventRegister(ref provider, IntPtr.Zero, IntPtr.Zero, out registration);
        if (status != 0) throw new Win32Exception((int)status);
    }

    internal void Write(int serial, uint thread, long begin, long end, int calls, long result)
    {
        var descriptor = new Descriptor { Id = 1, Version = WithCode ? (byte)2 : (byte)1, Level = 4 };
        var window = new Window
        {
            Magic = WithCode ? 0x3257414bu : 0x3157414bu, // KAW2 requires code observations
            Run = run, Serial = serial, Process = Environment.ProcessId, Thread = thread,
            Begin = begin, End = end, Frequency = Stopwatch.Frequency, Calls = calls, Result = result
        };
        Emit(descriptor, window, (uint)Marshal.SizeOf<Window>());
    }

    internal void WriteCode(int serial, uint thread, int phase, Action<BinaryWriter> append)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        writer.Write(0x3143414b); // KAC1
        writer.Write(run.ToByteArray());
        writer.Write(serial);
        writer.Write(Environment.ProcessId);
        writer.Write(thread);
        writer.Write(phase);
        append(writer);
        if (stream.Length != 168) throw new InvalidDataException();
        Emit(new Descriptor { Id = 2, Version = 1, Level = 4 }, stream.ToArray(), (uint)stream.Length);
    }

    private void Emit(Descriptor descriptor, object payload, uint size)
    {
        var pinned = GCHandle.Alloc(payload, GCHandleType.Pinned);
        try
        {
            var data = new Data { Pointer = pinned.AddrOfPinnedObject(), Size = size };
            uint status = EventWrite(registration, ref descriptor, 1, ref data);
            if (status != 0) throw new Win32Exception((int)status);
        }
        finally
        {
            pinned.Free();
        }
    }

    public void Dispose()
    {
        if (registration == 0) return;
        uint status = EventUnregister(registration);
        if (status != 0) throw new Win32Exception((int)status);
        registration = 0;
    }
}
