using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using Microsoft.Diagnostics.Tracing;

internal static class DirectoryDriverEvidence
{
    private sealed class Packet
    {
        internal int Group, Identity;
        internal bool Completed;
    }

    private sealed class Call
    {
        internal long Tick;
        internal int Cpu, Stacks, Pid, Tid, Frames, In, Out;
        internal long Before, After;
        internal string Digest, Stack;
    }

    internal static int Run(string path, int issuer, long begin, long end, bool terminals)
    {
        if (issuer <= 0 || begin <= 0 || end <= begin) { return 2; }
        using (File.OpenRead(path))
        using (var source = new ETWTraceEventSource(path))
        using (var hash = SHA256.Create())
        {
            var opens = new HashSet<ulong>();
            var packets = new Dictionary<ulong, Packet>();
            var identities = new Dictionary<ulong, int>();
            var rows = new List<object>();
            var calls = new List<Call>();
            var counts = new int[5];
            var notifications = new int[2];
            var endCounts = new int[2];
            var fileEnds = new List<object>();
            int issuerCalls = 0, objectCalls = 0, next = 0, zeroPackets = 0;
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
                opens.Add(e.FileObject);
            };
            source.Kernel.FileIOCleanup += e => { if (inside(e)) { opens.Remove(e.FileObject); } };
            source.Kernel.FileIOClose += e => { if (inside(e)) { opens.Remove(e.FileObject); } };
            Action<TraceEvent, Packet, int, int, int> save = (e, packet, major, minor, match) =>
            {
                if (rows.Count >= 256) { throw new InvalidDataException("Dispatch limit"); }
                string payload = digest(e);
                if (major == 12 && (minor == 2 || minor == 3))
                { calls.Add(new Call { Tick = e.TimeStampQPC, Cpu = e.ProcessorNumber, Digest = payload }); }
                rows.Add(new { op = (int)e.Opcode, version = e.Version, width = e.PointerSize, bytes = e.EventDataLength,
                    tick = e.TimeStampQPC.ToString(CultureInfo.InvariantCulture), cpu = e.ProcessorNumber,
                    digest = payload, group = packet.Group, identity = packet.Identity, major, minor, match = unchecked((uint)match) });
            };
            source.Kernel.DiskIODriverMajorFunctionCall += e =>
            {
                ++counts[0];
                if (!inside(e)) { return; }
                if (e.ThreadID == issuer) { ++issuerCalls; }
                bool notify = e.MajorFunction == 12 && (e.MinorFunction == 2 || e.MinorFunction == 3);
                if (notify)
                {
                    ++notifications[e.MinorFunction-2];
                    if (opens.Contains(e.FileKey)) { ++objectCalls; }
                    if (e.Irp == 0) { ++zeroPackets; }
                }
                Packet packet;
                if (packets.TryGetValue(e.Irp, out packet) && packet.Completed) { packets.Remove(e.Irp); packet = null; }
                if (packet == null)
                {
                    if (!notify || e.Irp == 0) { return; }
                    if (packets.Count >= 16) { throw new InvalidDataException("Packet limit"); }
                    int identity;
                    if (!identities.TryGetValue(e.Irp, out identity)) { identities.Add(e.Irp, identity = identities.Count+1); }
                    packets.Add(e.Irp, packet = new Packet { Group = ++next, Identity = identity });
                }
                save(e, packet, e.MajorFunction, e.MinorFunction, e.UniqMatchID);
            };
            Action<TraceEvent, int, ulong, int> follow = (e, index, irp, match) =>
            {
                ++counts[index];
                Packet packet;
                if (!inside(e) || !packets.TryGetValue(irp, out packet)) { return; }
                save(e, packet, -1, -1, match);
                if (index == 4) { packet.Completed = true; }
            };
            source.Kernel.DiskIODriverMajorFunctionReturn += e => follow(e, 1, e.Irp, e.UniqMatchID);
            source.Kernel.DiskIODriverCompletionRoutine += e => follow(e, 2, e.IrpPtr, e.UniqMatchID);
            source.Kernel.DiskIODriverCompleteRequest += e => follow(e, 3, e.Irp, e.UniqMatchID);
            source.Kernel.DiskIODriverCompleteRequestReturn += e => follow(e, 4, e.Irp, e.UniqMatchID);
            if (!source.Process() || source.EventsLost != 0) { return 1; }

            using (var second = new ETWTraceEventSource(path))
            {
                if (terminals)
                {
                    Action<TraceEvent, int, ulong, uint, ulong> endRecord = (e, kind, irp, status, info) =>
                    {
                        int identity;
                        if (!identities.TryGetValue(irp, out identity)) { return; }
                        if (fileEnds.Count >= 256) { throw new InvalidDataException("File end limit"); }
                        fileEnds.Add(new { provider = kind == 0 ? "classic" : "manifest", identity,
                            tick = e.TimeStampQPC.ToString(CultureInfo.InvariantCulture), version = e.Version, width = e.PointerSize,
                            bytes = e.EventDataLength, digest = digest(e), status, information = info <= 4096 ? (uint?)info : null });
                    };
                    second.Kernel.FileIOOperationEnd += e =>
                    {
                        if (!inside(e)) { return; }
                        ++endCounts[0];
                        if (e.Version != 3 || e.EventDataLength != 2*e.PointerSize+4) { throw new InvalidDataException("Classic end layout"); }
                        endRecord(e, 0, e.IrpPtr, unchecked((uint)e.NtStatus), e.ExtraInfo);
                    };
                    var provider = new Guid("edd08927-9cc4-4e65-b970-c2560fb5c289");
                    second.AllEvents += e =>
                    {
                        if (e.ProviderGuid != provider || (int)e.ID != 24 || !inside(e)) { return; }
                        ++endCounts[1];
                        int w = e.PointerSize;
                        byte[] bytes = e.EventData();
                        if (e.Version != 0 || (int)e.Opcode != 0 || (w != 4 && w != 8) || bytes.Length != 2*w+4)
                        { throw new InvalidDataException("Manifest end layout"); }
                        ulong irp = w == 8 ? BitConverter.ToUInt64(bytes, 0) : BitConverter.ToUInt32(bytes, 0);
                        ulong info = w == 8 ? BitConverter.ToUInt64(bytes, w) : BitConverter.ToUInt32(bytes, w);
                        endRecord(e, 1, irp, BitConverter.ToUInt32(bytes, 2*w), info);
                    };
                }
                second.Kernel.StackWalkStack += e =>
                {
                    foreach (var c in calls)
                    {
                        if (e.EventTimeStampQPC != c.Tick || e.ProcessorNumber != c.Cpu) { continue; }
                        ++c.Stacks;
                        byte[] bytes = e.EventData();
                        if (c.Stacks != 1 || bytes.Length <= 16 || e.FrameCount <= 0 || e.FrameCount > 192 ||
                            bytes.Length != 16+e.PointerSize*e.FrameCount || BitConverter.ToInt64(bytes, 0) != c.Tick) { continue; }
                        c.Pid = BitConverter.ToInt32(bytes, 8);
                        c.Tid = BitConverter.ToInt32(bytes, 12);
                        c.Frames = e.FrameCount;
                        c.Stack = digest(e);
                    }
                };
                second.Kernel.ThreadCSwitch += e =>
                {
                    if (!inside(e)) { return; }
                    foreach (var c in calls)
                    {
                        if (e.ProcessorNumber != c.Cpu) { continue; }
                        if (e.TimeStampQPC < c.Tick && e.TimeStampQPC > c.Before)
                        { c.Before = e.TimeStampQPC; c.In = e.NewThreadID; }
                        if (e.TimeStampQPC > c.Tick && (c.After == 0 || e.TimeStampQPC < c.After))
                        { c.After = e.TimeStampQPC; c.Out = e.OldThreadID; }
                    }
                };
                if (!second.Process() || second.EventsLost != 0) { return 1; }
            }
#pragma warning restore 618
            var contexts = calls.ConvertAll(c => new { tick = c.Tick.ToString(CultureInfo.InvariantCulture), c.Cpu, c.Digest,
                c.Stacks, c.Stack, c.Frames, c.Pid, c.Tid, c.In, c.Out, c.Before, c.After });
            var json = new JavaScriptSerializer();
            if (terminals)
            {
                Console.WriteLine(json.Serialize(new { schema = "kn.traceevent_directory_driver_terminals.v1",
                    counts, notifications, issuerCalls, objectCalls, zeroPackets, rows, contexts, endCounts, fileEnds }));
            }
            else
            {
                Console.WriteLine(json.Serialize(new { schema = "kn.traceevent_directory_driver.v2",
                    counts, notifications, issuerCalls, objectCalls, zeroPackets, rows, contexts }));
            }
            return 0;
        }
    }
}
