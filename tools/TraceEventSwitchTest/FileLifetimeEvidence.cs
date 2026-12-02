using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;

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
        internal int Tid, Pid, Cpu, IssuingTid;
        private string directoryFields = "";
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
            Tid = e.ThreadID;
            Pid = e.ProcessID;
            Cpu = e.ProcessorNumber;
            var directory = e as FileIODirEnumTraceData;
            if (directory != null)
            {
                IssuingTid = BitConverter.ToInt32(bytes, 3 * width);
                int prefix = 3 * width + 16, terminator = prefix;
                while (terminator + 1 < length && (bytes[terminator] != 0 || bytes[terminator + 1] != 0)) { terminator += 2; }
                if (terminator + 1 >= length) { throw new InvalidDataException("Unterminated directory query pattern"); }
                directoryFields = string.Format(CultureInfo.InvariantCulture,
                    ",\"issuing_tid\":{0},\"query_length\":{1},\"dir_info_class\":{2},\"dir_file_index\":{3},\"pattern_sha256\":\"{4}\"",
                    unchecked((uint)IssuingTid), unchecked((uint)directory.Length), unchecked((uint)directory.InfoClass),
                    unchecked((uint)directory.FileIndex), Digest(bytes, prefix, terminator-prefix));
            }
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
                "\"payload_bytes\":{4},\"payload_sha256\":\"{5}\",\"open_path_sha256\":{6},\"ntstatus\":{7},\"extra\":{8}{9}}}",
                role, opcode, Qpc, width, length, payload, openPath == null ? "null" : "\"" + openPath + "\"",
                status.HasValue ? status.Value.ToString(CultureInfo.InvariantCulture) : "null",
                extra.HasValue ? extra.Value.ToString(CultureInfo.InvariantCulture) : "null", directoryFields));
        }
    }

    internal static int RenameThreads(string path, int issuer, int actor)
    {
        var rows = new List<object>();
        int classicNotifications = 0, manifestNotifications = 0;
        var kernelFile = new Guid("edd08927-9cc4-4e65-b970-c2560fb5c289");
        using (var source = new ETWTraceEventSource(path))
        {
            Action<TraceEvent, bool> file = (e, create) =>
            {
                if (e.Version != 3) { return; }
                byte[] bytes = e.EventData();
                int tidAt = (create ? 2 : 3) * e.PointerSize;
                if (bytes.Length < tidAt+4) { throw new InvalidDataException("Short file record"); }
                int tid = BitConverter.ToInt32(bytes, tidAt);
                if (tid != issuer && !(create && tid == actor)) { return; }
                string name = null;
                if (create)
                {
                    int begin = tidAt+16, end = begin;
                    while (end+1 < bytes.Length && (bytes[end] != 0 || bytes[end+1] != 0)) { end += 2; }
                    if (end+1 >= bytes.Length) { throw new InvalidDataException("Unterminated open path"); }
                    name = Digest(bytes, begin, end-begin);
                }
                rows.Add(new { op = (int)e.Opcode, tick = Tick(e), tid, digest = Digest(bytes, 0, bytes.Length), name });
            };
            source.Kernel.FileIOCreate += e => file(e, true);
            source.Kernel.FileIODirNotify += e => { ++classicNotifications; file(e, false); };
            source.AllEvents += e =>
            {
                if (e.ProviderGuid != kernelFile) { return; }
                int id = (int)e.ID;
                if (id == 25) { ++manifestNotifications; }
                if ((id != 19 && id != 25 && id != 27) || e.Version != 1) { return; }
                byte[] bytes = e.EventData();
                int offset = (id == 25 ? 3 : 4) * e.PointerSize;
                if (bytes.Length < offset + (id == 25 ? 16 : 8)) { throw new InvalidDataException(); }
                int tid = BitConverter.ToInt32(bytes, offset);
                if (tid != (id == 25 ? issuer : actor)) { return; }
                uint info = BitConverter.ToUInt32(bytes, offset + (id == 25 ? 8 : 4));
                string name = null;
                if (id == 27)
                {
                    int begin = offset + 8, end = begin;
                    while (end+1 < bytes.Length && (bytes[end] != 0 || bytes[end+1] != 0)) { end += 2; }
                    if (end+1 >= bytes.Length) { throw new InvalidDataException(); }
                    name = Digest(bytes, begin, end-begin);
                }
                rows.Add(new { op = -1, id, tick = Tick(e), tid, info, digest = Digest(bytes, 0, bytes.Length), name });
            };
            source.Kernel.ThreadCSwitch += e =>
            {
                if (e.OldThreadID == issuer || e.NewThreadID == issuer)
                { rows.Add(new { op = 36, tick = Tick(e), oldTid = e.OldThreadID, newTid = e.NewThreadID, state = (int)e.OldThreadState }); }
            };
            source.Kernel.DispatcherReadyThread += e =>
            {
                if (e.AwakenedThreadID == issuer) { rows.Add(new { op = 50, tick = Tick(e), tid = e.AwakenedThreadID }); }
            };
            if (!source.Process() || source.EventsLost != 0) { return 1; }
        }
        rows.Add(new { op = -2, classicNotifications, manifestNotifications });
        var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
        foreach (var row in rows) { Console.WriteLine(serializer.Serialize(row)); }
        return 0;
    }

    internal static int ManifestNotification(string path, string time)
    {
        long wanted;
        if (!long.TryParse(time, NumberStyles.None, CultureInfo.InvariantCulture, out wanted) || wanted <= 0) { return 2; }
        var provider = new Guid("edd08927-9cc4-4e65-b970-c2560fb5c289");
        int matches = 0, conflicts = 0, width = 0;
        ulong packet = 0;
        string issue = null, end = null;
        uint? status = null;
        long? endTick = null;
        using (var source = new ETWTraceEventSource(path))
        {
            source.AllEvents += e =>
            {
                if (e.ProviderGuid != provider) { return; }
                int id = (int)e.ID;
                long tick = Tick(e);
                byte[] bytes = e.EventData();
                if (id == 25 && e.Version == 1 && tick == wanted)
                {
                    ++matches;
                    width = e.PointerSize;
                    if ((width != 4 && width != 8) || bytes.Length < 3*width+16) { throw new InvalidDataException(); }
                    packet = width == 8 ? BitConverter.ToUInt64(bytes, 0) : BitConverter.ToUInt32(bytes, 0);
                    issue = Digest(bytes, 0, bytes.Length);
                    return;
                }
                if (matches != 1 || end != null || id == 10 || id == 11) { return; }
                int offset = id == 15 || id == 16 ? 8 : 0;
                if (id < 12 || id > 34 || e.Version > 1 || e.PointerSize != width || bytes.Length < offset+width)
                { ++conflicts; return; }
                ulong key = width == 8 ? BitConverter.ToUInt64(bytes, offset) : BitConverter.ToUInt32(bytes, offset);
                if (key != packet) { return; }
                if (id != 24 || e.Version != 0 || bytes.Length < 2*width+4) { ++conflicts; return; }
                end = Digest(bytes, 0, bytes.Length);
                status = BitConverter.ToUInt32(bytes, 2*width);
                endTick = tick;
            };
            if (!source.Process() || source.EventsLost != 0) { return 1; }
        }
        var json = new System.Web.Script.Serialization.JavaScriptSerializer();
        Console.WriteLine(json.Serialize(new { matches, issue, end, endTick, status, conflicts }));
        return matches == 1 && packet != 0 ? 0 : 1;
    }

    internal static int Run(string path, string selector)
    {
        string[] parts = selector.Split('@');
        int opcode;
        long tick;
        if (parts.Length != 2 || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out opcode) ||
            (opcode != 67 && opcode != 68 && opcode != 73 && opcode != 72 && opcode != 77) ||
            !long.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out tick) || tick <= 0) { return 2; }
        int matches = 0, width = 0, enumerations = 0, notifications = 0;
        ulong fileObject = 0;
        Row operation = null;
        Action<TraceEvent, ulong, ulong> select = (e, obj, packet) =>
        {
            if (e.Version == 3 && (int)e.Opcode == 72) { ++enumerations; }
            if (e.Version == 3 && (int)e.Opcode == 77) { ++notifications; }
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
            source.Kernel.FileIODirEnum += e => select(e, e.FileObject, e.IrpPtr);
            source.Kernel.FileIODirNotify += e => select(e, e.FileObject, e.IrpPtr);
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
            if (opcode == 72 || opcode == 77)
            {
                output.WriteLine(string.Format(CultureInfo.InvariantCulture,
                    "{{\"lifetime_witness\":\"directory_counts\",\"enumerations\":{0},\"notifications\":{1}}}", enumerations, notifications));
            }
            foreach (var row in boundaries) { row.Write(output, "boundary"); }
            bool haveOpenEnd = false, haveIoEnd = false;
            Row ioEnd = null;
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
                    ioEnd = new Row(e, e.IrpPtr);
                    ioEnd.Write(output, "io_end", unchecked((uint)e.NtStatus), e.ExtraInfo);
                    haveIoEnd = true;
                }
            };
            if (!source.Process() || source.EventsLost != 0) { return 1; }
            if (ioEnd != null && (opcode == 72 || opcode == 77))
            { return DirectoryDispatchEvidence.Write(path, output, operation.IssuingTid, ioEnd.Qpc, ioEnd.Cpu, ioEnd.Pid, ioEnd.Tid); }
            return 0;
        }
    }
}
