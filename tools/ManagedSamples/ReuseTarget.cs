using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;

namespace KnLiveDbg.ManagedSamples;

static partial class Target
{
    internal const int Generations = 4;
    internal const string BodyType = "KnLiveDbg.SampleBodies.Bodies";
    internal static string BodyName(int index) => index % 2 == 0 ? "First" : "Second";

    static void Expect(string request)
    {
        if (Command(20) != request) throw new IOException();
    }

    // The only input assembly is a build-time resource of the pinned image.
    // Return from this frame before testing the weak reference.
    [MethodImpl(MethodImplOptions.NoInlining)]
    static WeakReference RunGeneration(Marker marker, long challenge, int index)
    {
        int start = index * 6;
        marker.Checkpoint(start + 1, challenge, Stopwatch.GetTimestamp());
        var context = new AssemblyLoadContext(null, isCollectible: true);
        var weak = new WeakReference(context, trackResurrection: true);
        using var stream = typeof(Target).Assembly.GetManifestResourceStream("SampleBodies.dll")!;
        var type = context.LoadFromStream(stream).GetType(BodyType, throwOnError: true)!;
        var method = type.GetMethod(BodyName(index))!;
        var work = method.CreateDelegate<Func<int, long>>();
        GC.KeepAlive(work(0));
        marker.Checkpoint(start + 2, challenge, Stopwatch.GetTimestamp());
        Console.WriteLine($"{index} {method.MethodHandle.Value.ToInt64()} {method.MetadataToken}");
        Expect($"run {index}");
        marker.Checkpoint(start + 3, challenge, Stopwatch.GetTimestamp());
        long result = work(400);
        marker.Checkpoint(start + 4, challenge, Stopwatch.GetTimestamp());
        GC.KeepAlive(result);
        Console.WriteLine(index);
        Expect($"unload {index}");
        marker.Checkpoint(start + 5, challenge, Stopwatch.GetTimestamp());
        context.Unload();
        GC.KeepAlive(work);
        return weak;
    }

    static long ExerciseGenerations(Marker marker, long challenge, bool unload)
    {
        // Keep a sibling in the same dynamic module alive. The JIT can then
        // recycle a method slot without releasing the backing page.
        var sibling = unload ? CompileWork(challenge, Generations) : null;
        Console.WriteLine(Generations);
        for (int i = 0; i < Generations; i++)
        {
            Expect($"load {i}");
            var weak = unload ? RunExpression(marker, challenge, i) : RunGeneration(marker, challenge, i);
            int collections = 0;
            do
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                collections++;
            } while (collections < 3 || (weak.IsAlive && collections < 12));
            if (weak.IsAlive) throw new IOException();
            marker.Checkpoint(i * 6 + 6, challenge, Stopwatch.GetTimestamp());
            Console.WriteLine($"{i} {collections}");
        }
        Expect("finish");
        GC.KeepAlive(sibling);
        return Generations;
    }
}
