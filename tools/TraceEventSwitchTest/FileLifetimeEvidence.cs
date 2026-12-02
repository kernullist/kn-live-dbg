using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using Microsoft.Diagnostics.Tracing;

// Independent typed TraceEvent comparison for the pinned, single-logger test ETL.
// Its event stream has different ordinal semantics from native ProcessTrace.
internal static class FileLifetimeEvidence
{
#pragma warning disable 618
    private static long Tick(TraceEvent e) { return e.TimeStampQPC; }
#pragma warning restore 618

    private static string Digest(byte[] data, int offset, int length)
    {
        using (var sha = SHA256.Create())
        { return BitConverter.ToString(sha.ComputeHash(data, offset, length)).Replace("-", "").ToLowerInvariant(); }
    }

    private sealed class Row
    {
        internal long Qpc;
        internal ulong Packet;
        private readonly int opcode, width, length;
        private readonly string payload, openPath;

        internal Row(TraceEvent e, ulong packet)
        {
            Qpc = Tick(e);
            Packet = packet;
            opcode = (int)e.Opcode;
            width = e.PointerSize;
            byte[] bytes = e.EventData();
            length = bytes.Length;
            payload = Digest(bytes, 0, length);
            if (opcode != 64) { return; }
            int begin = 2 * width + 16, end = begin;
            while (end + 1 < length && (bytes[end] != 0 || bytes[end + 1] != 0)) { end += 2; }
            if (end + 1 >= length) { throw new InvalidDataException("Unterminated create spelling"); }
            openPath = Digest(bytes, begin, end - begin);
        }

        internal void Write(TextWriter output, string role, uint? status = null, ulong? extra = null)
        {
            output.WriteLine(string.Format(CultureInfo.InvariantCulture,
                "{{\"lifetime_witness\":\"{0}\",\"opcode\":{1},\"raw_timestamp\":\"{2}\",\"pointer_bytes\":{3}," +
                "\"payload_bytes\":{4},\"payload_sha256\":\"{5}\",\"open_path_sha256\":{6},\"ntstatus\":{7},\"extra\":{8}}}",
                role, opcode, Qpc, width, length, payload, openPath == null ? "null" : "\"" + openPath + "\"",
                status.HasValue ? status.Value.ToString(CultureInfo.InvariantCulture) : "null",
                extra.HasValue ? extra.Value.ToString(CultureInfo.InvariantCulture) : "null"));
        }
    }

    internal static int Run(string path, string selector)
    {
        string[] parts = selector.Split('@');
        int opcode;
        long tick;
        if (parts.Length != 2 || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out opcode) ||
            (opcode != 67 && opcode != 68 && opcode != 73) ||
            !long.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out tick) || tick <= 0) { return 2; }
        int matches = 0, width = 0;
        ulong fileObject = 0;
        Row operation = null;
        Action<TraceEvent, ulong, ulong> select = (e, obj, packet) =>
        {
            if (e.Version != 3 || (int)e.Opcode != opcode || Tick(e) != tick) { return; }
            ++matches;
            width = e.PointerSize;
            fileObject = obj;
            operation = new Row(e, packet);
        };
        using (var source = new ETWTraceEventSource(path))
        {
            source.Kernel.FileIORead += e => select(e, e.FileObject, e.IrpPtr);
            source.Kernel.FileIOWrite += e => select(e, e.FileObject, e.IrpPtr);
            source.Kernel.FileIOFlush += e => select(e, e.FileObject, e.IrpPtr);
            if (!source.Process() || source.EventsLost != 0 || matches != 1 || fileObject == 0) { return 1; }
        }
        var boundaries = new List<Row>();
        Row open = null;
        Action<TraceEvent, ulong, ulong> boundary = (e, obj, packet) =>
        {
            if (e.Version != 3 || e.PointerSize != width || obj != fileObject) { return; }
            var row = new Row(e, packet);
            boundaries.Add(row);
            if (row.Qpc >= tick) { return; }
            if ((int)e.Opcode == 64) { open = row; }
            if ((int)e.Opcode == 66) { open = null; }
        };
        using (var source = new ETWTraceEventSource(path))
        {
            source.Kernel.FileIOCreate += e => boundary(e, e.FileObject, e.IrpPtr);
            source.Kernel.FileIOCleanup += e => boundary(e, e.FileObject, e.IrpPtr);
            source.Kernel.FileIOClose += e => boundary(e, e.FileObject, e.IrpPtr);
            if (!source.Process() || source.EventsLost != 0) { return 1; }
        }
        using (var output = new StreamWriter(Console.OpenStandardOutput()))
        using (var source = new ETWTraceEventSource(path))
        {
            operation.Write(output, "io");
            foreach (var row in boundaries) { row.Write(output, "boundary"); }
            bool haveOpenEnd = false, haveIoEnd = false;
            source.Kernel.FileIOOperationEnd += e =>
            {
                if (e.Version != 3 || e.PointerSize != width) { return; }
                if (open != null && !haveOpenEnd && e.IrpPtr == open.Packet && Tick(e) > open.Qpc)
                {
                    new Row(e, e.IrpPtr).Write(output, "create_end", unchecked((uint)e.NtStatus), e.ExtraInfo);
                    haveOpenEnd = true;
                }
                if (!haveIoEnd && e.IrpPtr == operation.Packet && Tick(e) > tick)
                {
                    new Row(e, e.IrpPtr).Write(output, "io_end", unchecked((uint)e.NtStatus), e.ExtraInfo);
                    haveIoEnd = true;
                }
            };
            return source.Process() && source.EventsLost == 0 ? 0 : 1;
        }
    }
}
