using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace KnLiveDbg.ManagedSamples;

static partial class Target
{
    internal const int ArithmeticCount = 6;
    internal const string ArithmeticTrace = "arithmetic.etl";

    internal static Guid RunId(long challenge, string supervisor)
    {
        var bytes = Encoding.ASCII.GetBytes($"{supervisor}{challenge:x16}");
        return new Guid(SHA256.HashData(bytes).AsSpan(0, 16));
    }

    static int ExerciseArithmetic(Marker marker, long challenge, string supervisor)
    {
        // The supervisor creates a fresh private working directory for this launch.
        return HuntClrWorkload.RecordTimed(Path.GetFullPath(ArithmeticTrace), RunId(challenge, supervisor),
            true, false, (prefix, windows, code) =>
            {
                if (code == null) throw new InvalidOperationException();
                return ExerciseGenerations(marker, challenge, true,
                    i => RunArithmetic(marker, challenge, i, prefix, windows, code));
            });
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    static WeakReference RunArithmetic(Marker marker, long challenge, int index,
                                       string prefix, ArithmeticMarkers windows, ArithmeticCode code)
    {
        int checkpoint = index * 6;
        int serial = index + 1;
        WeakReference? body = null;
        marker.Checkpoint(checkpoint + 1, challenge, Stopwatch.GetTimestamp());
        long result = TimedArithmetic.Calculate(prefix + serial, serial, windows, code, (weak, warmup) =>
        {
            body = weak;
            marker.Checkpoint(checkpoint + 2, challenge, Stopwatch.GetTimestamp());
            Console.WriteLine($"{index} {warmup}");
            Expect($"run {index}");
            marker.Checkpoint(checkpoint + 3, challenge, Stopwatch.GetTimestamp());
        }, () =>
        {
            marker.Checkpoint(checkpoint + 4, challenge, Stopwatch.GetTimestamp());
            Console.WriteLine(index);
            Expect($"unload {index}");
            marker.Checkpoint(checkpoint + 5, challenge, Stopwatch.GetTimestamp());
        });
        if (body == null || result != 7L * serial + 9) throw new InvalidDataException();
        return body;
    }
}
