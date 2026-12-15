#nullable enable
using System;
using System.Diagnostics;
using System.Linq.Expressions;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

// Keep the work inside each named method for an external sampler. This
// workload enables CLR events and window markers in its own process.
internal static class TimedArithmetic
{
    internal delegate int Workload(string prefix, ArithmeticMarkers windows, ArithmeticCode? code);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static long Calculate(string name, int serial, ArithmeticMarkers windows, ArithmeticCode? code,
        Action<WeakReference, long>? ready = null, Action? finished = null)
    {
        const int iterations = 1_000_000;
        var x = Expression.Parameter(typeof(long), "x");
        var total = Expression.Variable(typeof(long), "total");
        var remaining = Expression.Variable(typeof(int), "remaining");
        var done = Expression.Label();
        var term = Expression.Add(Expression.Multiply(x, Expression.Constant(3L)), Expression.Constant((long)serial));
        var body = Expression.Block(new[] { total, remaining },
            Expression.Assign(total, Expression.Constant(0L)),
            Expression.Assign(remaining, Expression.Constant(iterations)),
            Expression.Loop(Expression.IfThenElse(Expression.GreaterThan(remaining, Expression.Constant(0)),
                Expression.Block(Expression.AddAssign(total, term), Expression.PostDecrementAssign(remaining), Expression.Empty()),
                Expression.Break(done)), done),
            total);
        var method = Expression.Lambda<Func<long, long>>(body, name, false, new[] { x }).Compile();
        long input = 2L * serial + 3;
        long expected = (7L * serial + 9) * iterations;
        long warmup = method(input);
        if (warmup != expected) return -1;
        ready?.Invoke(new WeakReference(method.Method, trackResurrection: true), warmup);
        uint tid = GetCurrentThreadId();
        code?.Observe(windows, serial, tid, 1);
        long start = Stopwatch.GetTimestamp();
        long stop, result;
        int calls = 0;
        do
        {
            result = method(input);
            if (result != expected) return -1;
            ++calls;
            stop = Stopwatch.GetTimestamp();
        } while (stop - start < Stopwatch.Frequency / 4);
        if (GetCurrentThreadId() != tid) return -1;
        windows.Write(serial, tid, start, stop, calls, result);
        code?.Observe(windows, serial, tid, 2);
        if (finished != null) finished();
        else Console.WriteLine(FormattableString.Invariant(
                $"window {serial} {Environment.ProcessId} {tid} {start} {stop} {Stopwatch.Frequency} {calls} {result}"));
        GC.KeepAlive(method);
        return result / iterations;
    }
}
