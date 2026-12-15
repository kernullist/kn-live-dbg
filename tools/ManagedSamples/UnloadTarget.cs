using System.Diagnostics;
using System.Linq.Expressions;
using System.Runtime.CompilerServices;

namespace KnLiveDbg.ManagedSamples;

static partial class Target
{
    internal static string ExpressionName(long challenge, int index) => $"KnSample_{challenge:x16}_{index}";

    // The expression, constants and iteration counts are fixed by this build.
    static Func<int, long> CompileWork(long challenge, int index)
    {
        var count = Expression.Parameter(typeof(int), "count");
        var value = Expression.Variable(typeof(long), "value");
        var finish = Expression.Label(typeof(long));
        var factor = Expression.Constant(index % 2 == 0 ? 72313L : 63211L);
        var step = Expression.Add(Expression.Multiply(value, factor), Expression.Constant(39423L));
        var body = Expression.Block(new[] { value },
            Expression.Assign(value, Expression.Constant(17L)),
            Expression.Loop(Expression.IfThenElse(
                Expression.GreaterThan(Expression.PostDecrementAssign(count), Expression.Constant(0)),
                Expression.Assign(value, Expression.ExclusiveOr(step, Expression.Convert(count, typeof(long)))),
                Expression.Break(finish, value)), finish));
        return Expression.Lambda<Func<int, long>>(body, ExpressionName(challenge, index), [count]).Compile();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    static WeakReference RunExpression(Marker marker, long challenge, int index)
    {
        int start = index * 6;
        marker.Checkpoint(start + 1, challenge, Stopwatch.GetTimestamp());
        var work = CompileWork(challenge, index);
        var weak = new WeakReference(work.Method, trackResurrection: true);
        if (work.Method.Name != ExpressionName(challenge, index)) throw new IOException();
        long warm = work(32);
        marker.Checkpoint(start + 2, challenge, Stopwatch.GetTimestamp());
        Console.WriteLine($"{index} {warm}");
        Expect($"run {index}");
        marker.Checkpoint(start + 3, challenge, Stopwatch.GetTimestamp());
        long stop = Stopwatch.GetTimestamp() + Stopwatch.Frequency / 4;
        long result = 0;
        do { result ^= work(300000); } while (Stopwatch.GetTimestamp() < stop);
        marker.Checkpoint(start + 4, challenge, Stopwatch.GetTimestamp());
        GC.KeepAlive(result);
        Console.WriteLine(index);
        Expect($"unload {index}");
        marker.Checkpoint(start + 5, challenge, Stopwatch.GetTimestamp());
        GC.KeepAlive(work);
        return weak;
    }
}
