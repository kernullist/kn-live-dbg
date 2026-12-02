using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using Microsoft.Diagnostics.Tracing;

internal static class DirectoryDriverEvidence
{
    internal static int Run(string path, int issuer, long begin, long end)
    {
        if (issuer <= 0 || begin <= 0 || end <= begin) { return 2; }
        using (File.OpenRead(path))
        using (var source = new ETWTraceEventSource(path))
        using (var hash = SHA256.Create())
        {
            var opens = new Dictionary<ulong, string>();
            var packets = new Dictionary<ulong, int>();
            var rows = new List<object>();
            var counts = new int[5];
            var notifications = new int[2];
            int issuerCalls = 0, next = 0;
            Func<TraceEvent, string> digest = e => BitConverter.ToString(hash.ComputeHash(e.EventData())).Replace("-", "").ToLowerInvariant();
#pragma warning disable 618
            Func<TraceEvent, bool> inside = e => begin < e.TimeStampQPC && e.TimeStampQPC < end;
            source.Kernel.FileIOCreate += e =>
            {
                if (!inside(e)) { return; }
                opens.Remove(e.FileObject);
                if (e.Version != 3 || e.FileObject == 0 || e.EventDataLength < 2*e.PointerSize+16 ||
                    BitConverter.ToInt32(e.EventData(), 2*e.PointerSize) != issuer) { return; }
                if (opens.Count >= 512) { throw new InvalidDataException("Open limit"); }
                opens.Add(e.FileObject, digest(e));
            };
            source.Kernel.FileIOCleanup += e => { if (inside(e)) { opens.Remove(e.FileObject); } };
            source.Kernel.FileIOClose += e => { if (inside(e)) { opens.Remove(e.FileObject); } };
            Action<TraceEvent, int, int, string, int> save = (e, group, minor, opening, match) =>
            {
                if (rows.Count >= 512) { throw new InvalidDataException("Dispatch limit"); }
                rows.Add(new { op = (int)e.Opcode, version = e.Version, width = e.PointerSize, bytes = e.EventDataLength,
                    tick = e.TimeStampQPC.ToString(CultureInfo.InvariantCulture), pid = e.ProcessID, tid = e.ThreadID,
                    digest = digest(e), group, minor, opening, match });
            };
            source.Kernel.DiskIODriverMajorFunctionCall += e =>
            {
                ++counts[0];
                if (!inside(e)) { return; }
                if (e.ThreadID == issuer) { ++issuerCalls; }
                if (e.MajorFunction == 12 && (e.MinorFunction == 2 || e.MinorFunction == 3))
                { ++notifications[e.MinorFunction-2]; }
                string opening;
                if (e.MajorFunction != 12 || (e.MinorFunction != 2 && e.MinorFunction != 3) ||
                    e.Irp == 0 || !opens.TryGetValue(e.FileKey, out opening)) { return; }
                int group;
                if (!packets.TryGetValue(e.Irp, out group)) { packets.Add(e.Irp, group = ++next); }
                save(e, group, e.MinorFunction, opening, e.UniqMatchID);
            };
            Action<TraceEvent, int, ulong, int> follow = (e, index, irp, match) =>
            {
                ++counts[index];
                int group;
                if (inside(e) && packets.TryGetValue(irp, out group)) { save(e, group, 0, null, match); }
            };
            source.Kernel.DiskIODriverMajorFunctionReturn += e => follow(e, 1, e.Irp, e.UniqMatchID);
            source.Kernel.DiskIODriverCompletionRoutine += e => follow(e, 2, e.IrpPtr, e.UniqMatchID);
            source.Kernel.DiskIODriverCompleteRequest += e => follow(e, 3, e.Irp, e.UniqMatchID);
            source.Kernel.DiskIODriverCompleteRequestReturn += e => follow(e, 4, e.Irp, e.UniqMatchID);
#pragma warning restore 618
            if (!source.Process() || source.EventsLost != 0) { return 1; }
            Console.WriteLine(new JavaScriptSerializer().Serialize(new { schema = "kn.traceevent_directory_driver.v1",
                counts, notifications, issuerCalls, rows }));
            return 0;
        }
    }
}
