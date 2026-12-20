// An x64 arithmetic workload with its own file-backed CLR trace.
using System;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Linq.Expressions;
using System.Runtime.InteropServices;

internal static class HuntClrWorkload
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Wnode
    {
        public uint Size, Provider;
        public ulong HistoricalContext, Timestamp;
        public Guid Guid;
        public uint Clock, Flags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private sealed class Properties
    {
        public Wnode Header;
        public uint BufferKB, MinimumBuffers, MaximumBuffers, MaximumMB, Mode, FlushSeconds, EnableFlags;
        public int AgeLimit;
        public uint Buffers, FreeBuffers, EventsLost, Written, LogBuffersLost, RealTimeBuffersLost;
        public IntPtr LoggerThread;
        public uint FileOffset, NameOffset;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 1024)] public string Name = "";
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 1024)] public string FileName = "";

        public Properties(Guid session, string path)
        {
            Header.Size = (uint)Marshal.SizeOf(typeof(Properties));
            Header.Guid = session;
            Header.Clock = 1; // QueryPerformanceCounter
            Header.Flags = 0x20000; // WNODE_FLAG_TRACED_GUID
            BufferKB = 64;
            MaximumMB = 8;
            Mode = 0x1 | 0x800 | 0x20000; // sequential, private, in-process
            NameOffset = (uint)Marshal.OffsetOf(typeof(Properties), "Name").ToInt32();
            FileOffset = (uint)Marshal.OffsetOf(typeof(Properties), "FileName").ToInt32();
            FileName = path;
        }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint StartTraceW(out ulong handle, string name, [In, Out] Properties props);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint EnableTraceEx2(ulong handle, ref Guid provider, uint control, byte level,
        ulong anyKeyword, ulong allKeywords, uint timeout, IntPtr parameters);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ControlTraceW(ulong handle, IntPtr name, [In, Out] Properties props, uint control);
    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int info, [Out] byte[] data, int length, out int returned);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(IntPtr process, out long created, out long exited, out long kernel, out long user);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool QueryPerformanceFrequency(out long frequency);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool QueryPerformanceCounter(out long ticks);

    private static long Counter()
    {
        long ticks;
        if (!QueryPerformanceCounter(out ticks) || ticks <= 0)
            throw new InvalidOperationException("Workload clock unavailable");
        return ticks;
    }

    private static string SessionName(Guid run)
    {
        byte[] data = new byte[64];
        int returned;
        long created, exited, kernel, user;
        if (NtQuerySystemInformation(90, data, data.Length, out returned) < 0 || returned < 16 ||
            !GetProcessTimes(new IntPtr(-1), out created, out exited, out kernel, out user) || created <= 0)
            throw new InvalidOperationException("Process generation unavailable");
        string boot = BitConverter.ToString(data, 0, 16).Replace("-", "").ToLowerInvariant();
        return "KnArithmetic-" + run.ToString("N") + "-" + boot + "-" + created.ToString(CultureInfo.InvariantCulture);
    }

    private static void Check(uint status)
    {
        if (status != 0) throw new Win32Exception((int)status);
    }

    private static long Calculate(string name, int serial)
    {
        var x = Expression.Parameter(typeof(long), "x");
        var body = Expression.Add(Expression.Multiply(x, Expression.Constant(3L)), Expression.Constant((long)serial));
        var method = Expression.Lambda<Func<long, long>>(body, name, false, new[] { x }).Compile();
        return method(2L * serial + 3);
    }

    private static int Reuse(string prefix, Func<string, int, long> calculate)
    {
        // Keep the dynamic module alive while individual delegates retire.
        var anchor = Expression.Lambda<Func<int>>(Expression.Constant(42)).Compile();
        if (anchor() != 42) return 1;
        for (int i = 1; i <= 6; ++i)
        {
            if (calculate(prefix + i.ToString(CultureInfo.InvariantCulture), i) != 7L * i + 9) return 1;
            for (int pass = 0; pass < 6; ++pass)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }
        GC.KeepAlive(anchor);
        return 0;
    }

    private static int Record(string path, Guid session, bool enable, bool standalone, Func<ulong, Guid, int> run)
    {
        var clr = new Guid("e13c0d23-ccbc-4e12-931b-d9cc2eee27e4");
        ulong handle;
        Check(StartTraceW(out handle, SessionName(session), new Properties(session, path)));
        try
        {
            if (enable) Check(EnableTraceEx2(handle, ref clr, 1, 5, 0x10, 0, 5000, IntPtr.Zero));
            return run(handle, clr);
        }
        finally
        {
            var final = new Properties(session, "");
            Check(ControlTraceW(handle, IntPtr.Zero, final, 1));
            if (standalone)
                Console.WriteLine(String.Format(CultureInfo.InvariantCulture, "stopped {0} {1} {2}",
                    final.EventsLost, final.LogBuffersLost, final.RealTimeBuffersLost));
            else if ((final.EventsLost | final.LogBuffersLost | final.RealTimeBuffersLost) != 0)
                throw new IOException("Private CLR session loss");
        }
    }

#if NET10_0_OR_GREATER
    internal static int RecordTimed(string path, Guid session, bool withCode, bool standalone,
        TimedArithmetic.Workload run)
    {
        if (session == Guid.Empty || path.Length >= 1000 || File.Exists(path)) throw new IOException();
        string prefix = "KnArithmetic_" + session.ToString("N") + "_";
        return Record(path, session, true, standalone, (handle, clr) =>
        {
            using var windows = new ArithmeticMarkers(session, withCode);
            using var code = withCode ? new ArithmeticCode(prefix, clr) : null;
            var markers = ArithmeticMarkers.Provider;
            Check(EnableTraceEx2(handle, ref markers, 1, 4, 0, 0, 5000, IntPtr.Zero));
            return run(prefix, windows, code);
        });
    }
#endif

    private static int Main(string[] args)
    {
        Guid session;
        if (args.Length != 3 || !Guid.TryParseExact(args[1], "N", out session) ||
            (args[2] != "jit" && args[2] != "jit-clock" && args[2] != "no-provider" && args[2] != "reuse"
#if NET10_0_OR_GREATER
                && ((args[2] != "sample-reuse" && args[2] != "sample-reuse-code") || session == Guid.Empty)
#endif
            )) return 2;
        string path = Path.GetFullPath(args[0]);
        if (path.Length >= 1000 || File.Exists(path)) return 2;
        string prefix = "KnArithmetic_" + session.ToString("N") + "_";
        try
        {
#if NET10_0_OR_GREATER
            if (args[2] == "sample-reuse" || args[2] == "sample-reuse-code")
                return RecordTimed(path, session, args[2] == "sample-reuse-code", true,
                    (names, windows, code) => Reuse(names, (name, serial) => TimedArithmetic.Calculate(name, serial, windows, code)));
#endif
            return Record(path, session, args[2] != "no-provider", true, (handle, clr) =>
            {
                if (args[2] == "reuse") return Reuse(prefix, Calculate);
                bool timed = args[2] == "jit-clock";
                if (timed)
                {
                    long frequency;
                    if (!QueryPerformanceFrequency(out frequency) || frequency <= 0)
                        throw new InvalidOperationException("Workload frequency unavailable");
                    Counter();
                    Console.WriteLine("ready " + frequency.ToString(CultureInfo.InvariantCulture));
                }
                else Console.WriteLine("ready");
                long sum = 0;
                for (int serial = 1; serial <= 257; ++serial)
                {
                    var command = Console.ReadLine();
                    long received = timed ? Counter() : 0;
                    if (command == "stop") return 0;
                    if (command != "next" || serial > 256) return 2;
                    sum += Calculate(prefix + serial.ToString(CultureInfo.InvariantCulture), serial);
                    if (timed)
                    {
                        long ready = Counter();
                        Console.WriteLine(String.Format(CultureInfo.InvariantCulture, "{0} {1} {2} {3}",
                            serial, sum, received, ready));
                    }
                    else Console.WriteLine(String.Format(CultureInfo.InvariantCulture, "{0} {1}", serial, sum));
                }
                return 2;
            });
        }
        catch (Win32Exception error)
        {
            Console.Error.WriteLine("Win32 " + error.NativeErrorCode.ToString(CultureInfo.InvariantCulture));
            return 1;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }
}
