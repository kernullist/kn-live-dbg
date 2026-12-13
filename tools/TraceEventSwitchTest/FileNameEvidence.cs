using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;

// Independent test reader for a selected single-logger trace. Emit spelling
// hashes and local labels so the test never prints file paths or object values.
internal static class FileNameEvidence
{
    private sealed class Operand
    {
        internal int Opcode, Width, Label, Count;
        internal uint? Issuer;
        internal long Qpc;
        internal ulong Value;
    }

    // Match the exact integer recorded in the event header.
#pragma warning disable 618
    private static long Qpc(TraceEvent e) { return e.TimeStampQPC; }
#pragma warning restore 618

    // The file start's payload TTID identifies the issuer even if the header describes another thread.
    internal static bool Selector(string item, out int op, out long tick, out uint? issuer)
    {
        var parts = item.Split('@');
        op = 0;
        tick = 0;
        issuer = null;
        if ((parts.Length != 2 && parts.Length != 3) ||
            !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out op) ||
            !long.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out tick) || tick <= 0) { return false; }
        if (parts.Length == 2) { return true; }
        uint tid;
        if ((op != 67 && op != 68 && op != 73) ||
            !uint.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out tid) || tid == 0) { return false; }
        issuer = tid;
        return true;
    }

    internal static bool SameIssuer(TraceEvent e, uint? issuer)
    {
        if (!issuer.HasValue) { return true; }
        int width = e.PointerSize;
        int offset = ((int)e.Opcode == 73 ? 0 : 8) + 3 * width;
        byte[] data = e.EventData();
        return (width == 4 || width == 8) && data.Length >= offset + 4 &&
            BitConverter.ToUInt32(data, offset) == issuer.Value;
    }

    internal static int Run(string path, string selectors)
    {
        var operands = new List<Operand>();
        var ticks = new Dictionary<long, List<Operand>>();
        foreach (var item in selectors.Split(','))
        {
            int op;
            long tick;
            uint? issuer;
            if (operands.Count == 128 || !Selector(item, out op, out tick, out issuer)) { return 2; }
            List<Operand> at;
            if (!ticks.TryGetValue(tick, out at)) { at = new List<Operand>(); ticks.Add(tick, at); }
            if (at.Exists(x => x.Opcode == op && (!issuer.HasValue || !x.Issuer.HasValue || x.Issuer == issuer))) { return 2; }
            var operand = new Operand { Opcode = op, Qpc = tick, Issuer = issuer };
            at.Add(operand);
            operands.Add(operand);
        }
        Action<TraceEvent, ulong> match = (e, key) =>
        {
            List<Operand> at;
            if (e.Version != 3 || !ticks.TryGetValue(Qpc(e), out at)) { return; }
            foreach (var o in at)
            {
                if (o.Opcode != (int)e.Opcode || !SameIssuer(e, o.Issuer)) { continue; }
                ++o.Count;
                o.Width = e.PointerSize;
                o.Value = key;
            }
        };
        using (var source = new ETWTraceEventSource(path))
        {
            source.Kernel.FileIORead += e => match(e, e.FileKey);
            source.Kernel.FileIOWrite += e => match(e, e.FileKey);
            source.Kernel.FileIOFlush += e => match(e, e.FileKey);
            source.Kernel.DiskIORead += e => match(e, e.FileKey);
            source.Kernel.DiskIOWrite += e => match(e, e.FileKey);
            source.Kernel.DiskIOFlushBuffers += e => match(e, 0);
            if (!source.Process() || source.EventsLost != 0 || operands.Exists(o => o.Count != 1)) { return 1; }
        }
        var labels = new Dictionary<Tuple<int, ulong>, int>();
        using (var output = new StreamWriter(Console.OpenStandardOutput()))
        using (var hash = SHA256.Create())
        using (var source = new ETWTraceEventSource(path))
        {
            for (int i = 0; i < operands.Count; ++i)
            {
                var o = operands[i];
                var key = Tuple.Create(o.Width, o.Value);
                if (o.Value != 0 && !labels.TryGetValue(key, out o.Label)) { o.Label = i+1; labels.Add(key, o.Label); }
                output.WriteLine(string.Format(CultureInfo.InvariantCulture,
                    "{{\"operand_index\":{0},\"opcode\":{1},\"raw_timestamp\":\"{2}\",\"name_key_index\":{3}}}", i+1, o.Opcode, o.Qpc, o.Label));
            }
            Action<FileIONameTraceData> name = e =>
            {
                int label;
                if (!labels.TryGetValue(Tuple.Create(e.PointerSize, e.FileKey), out label)) { return; }
                byte[] bytes = e.EventData();
                int start = e.PointerSize, end = start;
                if ((start != 4 && start != 8) || bytes.Length < start+2) { throw new InvalidDataException("File name width"); }
                while (end+1 < bytes.Length && (bytes[end] != 0 || bytes[end+1] != 0)) { end += 2; }
                if (e.Version != 2 || end+1 >= bytes.Length ||
                    (start == 4 ? BitConverter.ToUInt32(bytes, 0) : BitConverter.ToUInt64(bytes, 0)) != e.FileKey)
                { throw new InvalidDataException("File name record layout"); }
                var digest = BitConverter.ToString(hash.ComputeHash(bytes, start, end-start)).Replace("-", "").ToLowerInvariant();
                output.WriteLine(string.Format(CultureInfo.InvariantCulture,
                    "{{\"name_key_index\":{0},\"opcode\":{1},\"raw_timestamp\":\"{2}\",\"spelling_bytes\":{3},\"name_spelling_sha256\":\"{4}\"}}",
                    label, (int)e.Opcode, Qpc(e), end-start, digest));
            };
            source.Kernel.FileIOName += name;
            source.Kernel.FileIOFileCreate += name;
            source.Kernel.FileIOFileDelete += name;
            source.Kernel.FileIOFileRundown += name;
            return source.Process() && source.EventsLost == 0 ? 0 : 1;
        }
    }
}
