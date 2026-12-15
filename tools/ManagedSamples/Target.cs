using Microsoft.Win32.SafeHandles;
using System.Diagnostics;
using System.Diagnostics.Tracing;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace KnLiveDbg.ManagedSamples;

[EventSource(Name = "KnLiveDbg-ManagedSample")]
sealed class Marker : EventSource
{
    internal static readonly Marker Log = new();

    // The manifest and the selected WriteEvent overload both use three Int64s.
    [Event(1, Level = EventLevel.Informational)]
    public void Stamp(long slot, long challenge, long tick) => WriteEvent(1, slot, challenge, tick);

    [Event(2, Level = EventLevel.Informational)]
    public void CodeWindow(string digest) => WriteEvent(2, digest);

    [Event(3, Level = EventLevel.Informational)]
    public void Checkpoint(long slot, long challenge, long tick) => WriteEvent(3, slot, challenge, tick);

    [Event(4, Level = EventLevel.Informational)]
    public void Supervisor(string nonce) => WriteEvent(4, nonce);
}

static partial class Target
{
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    internal static long ComputeSample(int milliseconds)
    {
        long stop = Stopwatch.GetTimestamp() + Stopwatch.Frequency * milliseconds / 1000;
        long value = 17;
        do
        {
            for (int i = 0; i < 300000; i++)
                value = unchecked((value * 72313 + 39423) ^ (i + 123));
        } while (Stopwatch.GetTimestamp() < stop);
        return value;
    }

    // Repeated calls let the runtime publish additional bodies on its own.
    // A different load is never inferred from the number of calls.
    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static long ComputeVersion(int iterations)
    {
        long value = 17;
        for (int i = 0; i < iterations; i++)
            value = unchecked((value * 72313 + 39423) ^ (i + 123));
        return value;
    }

    static long ExerciseVersions(int milliseconds)
    {
        long stop = Stopwatch.GetTimestamp() + Stopwatch.Frequency * milliseconds / 1000;
        long value = 17;
        do
        {
            for (int i = 0; i < 16; i++) value ^= ComputeVersion(8192 + i);
        } while (Stopwatch.GetTimestamp() < stop);
        return value;
    }

    // A synchronized Console.In reader can block before ReadLineAsync returns
    // a task. Keep the main thread free to enforce the handshake deadline.
    static string? Command(int seconds) =>
        Task.Run(Console.ReadLine).WaitAsync(TimeSpan.FromSeconds(seconds)).GetAwaiter().GetResult();

    internal static int Execute()
    {
        var marker = Marker.Log;
        using var thread = Native.SelfThread();
        Console.WriteLine($"{Environment.ProcessId} {Native.GetCurrentThreadId()} {thread.DangerousGetHandle().ToInt64()}");
        string? command = Command(20);
        bool versions = command == "versions";
        bool prepare = command == "prepare" || versions;
        if (prepare)
        {
            long begin = Stopwatch.GetTimestamp();
            var method = typeof(Target).GetMethod(versions ? nameof(ComputeVersion) : nameof(ComputeSample),
                System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
            GC.KeepAlive(versions ? ComputeVersion(131072) : ComputeSample(0));
            long ready = Stopwatch.GetTimestamp();
            Console.WriteLine($"{begin} {ready} {method.MethodHandle.Value.ToInt64()}");
            command = Command(30);
        }
        var request = command?.Split(' ');
        bool reuse = !prepare && request is [_, _, "reuse"];
        bool unload = !prepare && request is [_, _, "unload"];
        bool arithmetic = !prepare && request is [_, _, "arithmetic"];
        if (request is null || (!reuse && !unload && !arithmetic && request.Length is not (1 or 2)) ||
            !long.TryParse(request[0], out long challenge) ||
            challenge <= 0 || !marker.IsEnabled() || (versions && request.Length != 2)) return 1;
        if (request.Length >= 2)
        {
            if (request[1].Length != 64 || !request[1].All(char.IsAsciiHexDigitLower)) return 1;
            marker.Supervisor(request[1]);
        }
        long start = Stopwatch.GetTimestamp();
        marker.Stamp(1, challenge, start);
        long started = Stopwatch.GetTimestamp();
        long result = arithmetic ? ExerciseArithmetic(marker, challenge, request[1]) :
            reuse || unload ? ExerciseGenerations(marker, challenge, unload) :
            versions ? ExerciseVersions(120) : ComputeSample(prepare ? 250 : 750);
        if (prepare)
        {
            for (int part = 1; part <= (versions ? 3 : 2); part++)
            {
                marker.Checkpoint(2 * part - 1, challenge, Stopwatch.GetTimestamp());
                Console.WriteLine(part);
                if (Command(15) != $"continue {part}") return 1;
                marker.Checkpoint(2 * part, challenge, Stopwatch.GetTimestamp());
                result ^= versions ? ExerciseVersions(part == 1 ? 1100 : 450) : ComputeSample(250);
            }
        }
        long end = Stopwatch.GetTimestamp();
        marker.Stamp(2, challenge, end);
        long finished = Stopwatch.GetTimestamp();
        GC.KeepAlive(result);
        Console.WriteLine($"{start} {started} {end} {finished}");
        if (prepare || reuse || unload || arithmetic)
        {
            string? digest = Command(20);
            if (digest is not { Length: 64 } || !digest.All(char.IsAsciiHexDigitLower)) return 1;
            marker.CodeWindow(digest);
            Console.WriteLine("1");
        }
        return Command(30) == "stop" ? 0 : 1;
    }
}

static class Native
{
    const uint QueryAndWait = 0x100800;

    [DllImport("kernel32.dll")] internal static extern uint GetCurrentThreadId();
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool DuplicateHandle(IntPtr source, IntPtr value, IntPtr dest,
        out SafeWaitHandle handle, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll")] static extern uint GetProcessIdOfThread(SafeWaitHandle thread);
    [DllImport("kernel32.dll")] static extern uint GetThreadId(SafeWaitHandle thread);
    [DllImport("kernel32.dll")] static extern bool GetThreadTimes(SafeWaitHandle thread, out long created,
        out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll")] static extern bool GetProcessTimes(SafeProcessHandle process, out long created,
        out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(SafeHandle handle, uint timeout);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeThread(SafeWaitHandle thread, out uint code);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, System.Text.StringBuilder path, ref uint size);
    [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int id);
    [DllImport("kernel32.dll")] static extern uint GetFileType(IntPtr handle);

    internal static bool PrivatePipes() => GetFileType(GetStdHandle(-10)) == 3 &&
        GetFileType(GetStdHandle(-11)) == 3 && GetFileType(GetStdHandle(-12)) == 3;

    internal static SafeWaitHandle SelfThread()
    {
        if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), out var h, QueryAndWait, false, 0))
            throw new IOException();
        return h;
    }

    // The process handle is retained by the launching Process through exit.
    internal static SafeWaitHandle Bind(Process target, long[] hello)
    {
        var path = new System.Text.StringBuilder(32768);
        uint size = (uint)path.Capacity;
        if (hello[0] != target.Id || hello[1] <= 0 || hello[2] <= 0 ||
            !QueryFullProcessImageNameW(target.SafeHandle, 0, path, ref size) ||
            !string.Equals(path.ToString(), Environment.ProcessPath, StringComparison.OrdinalIgnoreCase) ||
            !DuplicateHandle(target.SafeHandle.DangerousGetHandle(), (IntPtr)hello[2], GetCurrentProcess(),
                out var thread, QueryAndWait, false, 0)) throw new IOException();
        if (GetThreadId(thread) == hello[1] && GetProcessIdOfThread(thread) == target.Id) return thread;
        thread.Dispose();
        throw new IOException();
    }

    internal static (long Process, long Thread, long ThreadExit, long ProcessExit) Times(
        Process target, SafeWaitHandle thread, bool ended)
    {
        uint wait = ended ? 0u : 258u;
        // The process can signal before the main thread handle does. Observe
        // both before reading exit times. The pre-release checks stay nonblocking.
        if (WaitForSingleObject(target.SafeHandle, 0) != wait ||
            WaitForSingleObject(thread, ended ? 5000u : 0u) != wait ||
            !GetProcessTimes(target.SafeHandle, out long pc, out long pe, out _, out _) ||
            !GetThreadTimes(thread, out long tc, out long te, out _, out _) || pc <= 0 || tc < pc ||
            (ended && (target.ExitCode != 0 || !GetExitCodeThread(thread, out uint code) || code != 0 || te < tc || pe < te)))
            throw new IOException();
        return (pc, tc, ended ? te : 0, ended ? pe : 0);
    }
}
