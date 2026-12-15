using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace KnLiveDbg.SampleBodies;

public static class Bodies
{
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    public static long First(int milliseconds)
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

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    public static long Second(int milliseconds)
    {
        long stop = Stopwatch.GetTimestamp() + Stopwatch.Frequency * milliseconds / 1000;
        long value = 31;
        do
        {
            for (int i = 0; i < 300000; i++)
                value = unchecked((value * 63211 + 24321) ^ (i + 201));
        } while (Stopwatch.GetTimestamp() < stop);
        return value;
    }
}
