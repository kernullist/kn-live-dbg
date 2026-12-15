using System.Buffers.Binary;
using System.Security.Cryptography;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers.Clr;

namespace KnLiveDbg.ManagedSamples;

static partial class Program
{
    sealed record MethodEvent(int event_id, string name, JitLoad method, string payload_sha256);

    // DynamicMethod doesn't expose a public MethodHandle. Use the name
    // observed at JIT start and load, including the per-launch challenge.
    static List<MethodEvent> ObserveExpressions(EventPipeEventSource source, bool arithmetic)
    {
        bool Named(string name) => name.StartsWith("KnSample_", StringComparison.Ordinal) ||
            (arithmetic && name.StartsWith("KnArithmetic_", StringComparison.Ordinal));
        var events = new List<MethodEvent>();
        void Add(TraceEvent e, string name, JitLoad method)
        {
            if (events.Count >= 32 || e.Version != 1 || method.method_id <= 0 || method.module_id <= 0 ||
                method.token != 0 || method.instance <= 0 || method.rejit_id != 0) throw new InvalidDataException();
            events.Add(new((int)e.ID, name, method, Convert.ToHexStringLower(SHA256.HashData(e.EventData()))));
        }

        source.Clr.MethodJittingStarted += m =>
        {
            if (!Named(m.MethodName)) return;
            if (m.MethodNamespace != "dynamicClass" || m.MethodILSize != 0) throw new InvalidDataException();
            Add(m, m.MethodName, new(Tick(m), m.ThreadID, m.MethodID, m.ModuleID, m.MethodToken, 0, 0, 0, m.ClrInstanceID));
        };
        void Observe(MethodLoadUnloadVerboseTraceData m)
        {
            if (!Named(m.MethodName)) return;
            if (m.MethodNamespace != "dynamicClass" ||
                (BinaryPrimitives.ReadUInt32LittleEndian(m.EventData().AsSpan(32)) & 9) != 9)
                throw new InvalidDataException();
            Add(m, m.MethodName, Load(m));
        }
        source.Clr.MethodLoadVerbose += Observe;
        source.Clr.MethodUnloadVerbose += Observe;
        return events;
    }

    static JitLoad ExpressionLoad(List<MethodEvent> events, string name, long tid)
    {
        if (events is not [{ event_id: 145 } start, { event_id: 143 } load] ||
            start.name != name || load.name != start.name ||
            start.method.tid != tid || load.method.tid != tid || start.method.tick >= load.method.tick ||
            start.method.method_id != load.method.method_id || start.method.module_id != load.method.module_id ||
            start.method.instance != load.method.instance) throw new InvalidDataException();
        return load.method;
    }

    static long ExpectedWarmup(int index)
    {
        long result = 17;
        for (int i = 31; i >= 0; --i)
            result = unchecked((result * (index % 2 == 0 ? 72313L : 63211L) + 39423L) ^ i);
        return result;
    }
}
